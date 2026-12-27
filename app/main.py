"""Sistema de Gestão de Chamados Técnicos — API REST.

Incrementos 1–3: usuários com papéis, autenticação com token assinado,
chamados com prioridade/status/SLA, comentários, persistência em banco
de dados (SQLite local; esquema compatível com PostgreSQL), autorização
por papel, métricas e front-end web simples servido pela própria API.
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

app = FastAPI(title="Sistema de Chamados Técnicos", version="0.3.0")

DB_PATH = os.environ.get("DATABASE_PATH", "chamados.db")


def _db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def _criar_tabelas() -> None:
    with _db() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS usuarios (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nome TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                senha_hash TEXT NOT NULL,
                papel TEXT NOT NULL DEFAULT 'solicitante'
            );
            CREATE TABLE IF NOT EXISTS chamados (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                titulo TEXT NOT NULL,
                descricao TEXT NOT NULL,
                categoria TEXT NOT NULL DEFAULT 'geral',
                prioridade TEXT NOT NULL DEFAULT 'media',
                status TEXT NOT NULL DEFAULT 'aberto',
                solicitante_id INTEGER NOT NULL REFERENCES usuarios(id),
                tecnico_id INTEGER REFERENCES usuarios(id),
                aberto_em TEXT NOT NULL,
                prazo_sla TEXT NOT NULL,
                resolvido_em TEXT,
                resolucao TEXT
            );
            CREATE TABLE IF NOT EXISTS comentarios (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                chamado_id INTEGER NOT NULL REFERENCES chamados(id),
                autor_id INTEGER NOT NULL REFERENCES usuarios(id),
                texto TEXT NOT NULL,
                criado_em TEXT NOT NULL
            );
            """
        )


_criar_tabelas()


class Papel(str, Enum):
    solicitante = "solicitante"
    tecnico = "tecnico"
    administrador = "administrador"


class Prioridade(str, Enum):
    baixa = "baixa"
    media = "media"
    alta = "alta"
    critica = "critica"


class Status(str, Enum):
    aberto = "aberto"
    em_atendimento = "em_atendimento"
    aguardando = "aguardando"
    resolvido = "resolvido"
    fechado = "fechado"


SLA_HORAS = {
    Prioridade.critica: 4,
    Prioridade.alta: 8,
    Prioridade.media: 24,
    Prioridade.baixa: 72,
}

TRANSICOES = {
    Status.aberto: {Status.em_atendimento, Status.aguardando},
    Status.em_atendimento: {Status.aguardando, Status.resolvido},
    Status.aguardando: {Status.em_atendimento, Status.resolvido},
    Status.resolvido: {Status.fechado, Status.em_atendimento},
    Status.fechado: set(),
}


def calcular_prazo_sla(prioridade: Prioridade, abertura: datetime) -> datetime:
    return abertura + timedelta(hours=SLA_HORAS[prioridade])


def transicao_valida(atual: Status, novo: Status) -> bool:
    return novo in TRANSICOES[atual]


class UsuarioIn(BaseModel):
    nome: str = Field(min_length=2)
    email: str
    senha: str = Field(min_length=6)
    papel: Papel = Papel.solicitante


class Usuario(BaseModel):
    id: int
    nome: str
    email: str
    papel: Papel


class LoginIn(BaseModel):
    email: str
    senha: str


class ChamadoIn(BaseModel):
    titulo: str = Field(min_length=3)
    descricao: str = Field(min_length=3)
    categoria: str = "geral"
    prioridade: Prioridade = Prioridade.media
    solicitante_id: int
    tecnico_id: Optional[int] = None


class Chamado(ChamadoIn):
    id: int
    status: Status = Status.aberto
    aberto_em: datetime
    prazo_sla: datetime
    resolvido_em: Optional[datetime] = None
    resolucao: Optional[str] = None
    sla_vencido: bool = False


class StatusIn(BaseModel):
    status: Status
    resolucao: Optional[str] = None


class ComentarioIn(BaseModel):
    autor_id: int
    texto: str = Field(min_length=1)


class Comentario(ComentarioIn):
    id: int
    chamado_id: int
    criado_em: datetime


# --- Autenticação: senha com PBKDF2 e token assinado (HMAC-SHA256) ---
_SEGREDO = os.environ.get("APP_SECRET", "segredo-de-desenvolvimento").encode()


def _hash_senha(senha: str, salt: Optional[bytes] = None) -> str:
    salt = salt or secrets.token_bytes(16)
    derivado = hashlib.pbkdf2_hmac("sha256", senha.encode(), salt, 100_000)
    return f"{salt.hex()}${derivado.hex()}"


def _senha_confere(senha: str, armazenado: str) -> bool:
    salt_hex, _ = armazenado.split("$", 1)
    return hmac.compare_digest(_hash_senha(senha, bytes.fromhex(salt_hex)), armazenado)


def _emitir_token(usuario: Usuario) -> str:
    payload = {"sub": usuario.id, "papel": usuario.papel.value,
               "exp": int((datetime.now(timezone.utc) + timedelta(hours=8)).timestamp())}
    corpo = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    assinatura = hmac.new(_SEGREDO, corpo.encode(), hashlib.sha256).hexdigest()
    return f"{corpo}.{assinatura}"


def _usuario_por_id(usuario_id: int) -> Optional[Usuario]:
    with _db() as conn:
        row = conn.execute("SELECT * FROM usuarios WHERE id = ?", (usuario_id,)).fetchone()
    return Usuario(id=row["id"], nome=row["nome"], email=row["email"],
                   papel=Papel(row["papel"])) if row else None


def usuario_autenticado(authorization: str = Header(default="")) -> Usuario:
    if not authorization.startswith("Bearer "):
        raise HTTPException(401, "Token ausente")
    token = authorization.removeprefix("Bearer ")
    try:
        corpo, assinatura = token.rsplit(".", 1)
        esperada = hmac.new(_SEGREDO, corpo.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(assinatura, esperada):
            raise ValueError
        payload = json.loads(base64.urlsafe_b64decode(corpo + "=" * (-len(corpo) % 4)))
        if payload["exp"] < int(datetime.now(timezone.utc).timestamp()):
            raise ValueError
        usuario = _usuario_por_id(payload["sub"])
        if usuario is None:
            raise ValueError
        return usuario
    except Exception:
        raise HTTPException(401, "Token inválido ou expirado")


def exigir_tecnico(usuario: Usuario = Depends(usuario_autenticado)) -> Usuario:
    if usuario.papel not in (Papel.tecnico, Papel.administrador):
        raise HTTPException(403, "Apenas técnico ou administrador pode executar esta ação")
    return usuario


def _chamado_da_linha(row: sqlite3.Row) -> Chamado:
    prazo = datetime.fromisoformat(row["prazo_sla"])
    return Chamado(
        id=row["id"], titulo=row["titulo"], descricao=row["descricao"],
        categoria=row["categoria"], prioridade=Prioridade(row["prioridade"]),
        status=Status(row["status"]), solicitante_id=row["solicitante_id"],
        tecnico_id=row["tecnico_id"],
        aberto_em=datetime.fromisoformat(row["aberto_em"]), prazo_sla=prazo,
        resolvido_em=(datetime.fromisoformat(row["resolvido_em"])
                      if row["resolvido_em"] else None),
        resolucao=row["resolucao"],
        sla_vencido=(row["status"] not in ("resolvido", "fechado")
                     and datetime.now(timezone.utc) > prazo),
    )


def _buscar_chamado(chamado_id: int) -> Chamado:
    with _db() as conn:
        row = conn.execute("SELECT * FROM chamados WHERE id = ?", (chamado_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Chamado não encontrado")
    return _chamado_da_linha(row)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/usuarios", status_code=201, response_model=Usuario)
def criar_usuario(dados: UsuarioIn):
    try:
        with _db() as conn:
            cur = conn.execute(
                "INSERT INTO usuarios (nome, email, senha_hash, papel) VALUES (?, ?, ?, ?)",
                (dados.nome, dados.email, _hash_senha(dados.senha), dados.papel.value))
            usuario_id = cur.lastrowid
    except sqlite3.IntegrityError:
        raise HTTPException(409, "E-mail já cadastrado")
    return Usuario(id=usuario_id, nome=dados.nome, email=dados.email, papel=dados.papel)


@app.get("/usuarios", response_model=list[Usuario])
def listar_usuarios():
    with _db() as conn:
        rows = conn.execute("SELECT * FROM usuarios ORDER BY id").fetchall()
    return [Usuario(id=r["id"], nome=r["nome"], email=r["email"],
                    papel=Papel(r["papel"])) for r in rows]


@app.post("/auth/login")
def login(dados: LoginIn):
    with _db() as conn:
        row = conn.execute("SELECT * FROM usuarios WHERE email = ?",
                           (dados.email,)).fetchone()
    if row is None or not _senha_confere(dados.senha, row["senha_hash"]):
        raise HTTPException(401, "E-mail ou senha inválidos")
    usuario = Usuario(id=row["id"], nome=row["nome"], email=row["email"],
                      papel=Papel(row["papel"]))
    return {"access_token": _emitir_token(usuario), "token_type": "bearer"}


@app.post("/chamados", status_code=201, response_model=Chamado)
def abrir_chamado(dados: ChamadoIn, _auth: Usuario = Depends(usuario_autenticado)):
    if _usuario_por_id(dados.solicitante_id) is None:
        raise HTTPException(404, "Solicitante não encontrado")
    if dados.tecnico_id is not None and _usuario_por_id(dados.tecnico_id) is None:
        raise HTTPException(404, "Técnico não encontrado")
    agora = datetime.now(timezone.utc)
    prazo = calcular_prazo_sla(dados.prioridade, agora)
    with _db() as conn:
        cur = conn.execute(
            """INSERT INTO chamados (titulo, descricao, categoria, prioridade, status,
               solicitante_id, tecnico_id, aberto_em, prazo_sla)
               VALUES (?, ?, ?, ?, 'aberto', ?, ?, ?, ?)""",
            (dados.titulo, dados.descricao, dados.categoria, dados.prioridade.value,
             dados.solicitante_id, dados.tecnico_id, agora.isoformat(), prazo.isoformat()))
        chamado_id = cur.lastrowid
    return _buscar_chamado(chamado_id)


@app.get("/chamados", response_model=list[Chamado])
def listar_chamados(status: Optional[Status] = None,
                    prioridade: Optional[Prioridade] = None,
                    tecnico_id: Optional[int] = None):
    sql, params = "SELECT * FROM chamados WHERE 1=1", []
    if status:
        sql += " AND status = ?"; params.append(status.value)
    if prioridade:
        sql += " AND prioridade = ?"; params.append(prioridade.value)
    if tecnico_id:
        sql += " AND tecnico_id = ?"; params.append(tecnico_id)
    with _db() as conn:
        rows = conn.execute(sql + " ORDER BY id", params).fetchall()
    return [_chamado_da_linha(r) for r in rows]


@app.get("/chamados/{chamado_id}", response_model=Chamado)
def detalhar_chamado(chamado_id: int):
    return _buscar_chamado(chamado_id)


@app.patch("/chamados/{chamado_id}/status", response_model=Chamado)
def mudar_status(chamado_id: int, dados: StatusIn,
                 _auth: Usuario = Depends(exigir_tecnico)):
    chamado = _buscar_chamado(chamado_id)
    if not transicao_valida(chamado.status, dados.status):
        raise HTTPException(
            422, f"Transição inválida: {chamado.status.value} -> {dados.status.value}")
    if dados.status == Status.resolvido and not (dados.resolucao or chamado.resolucao):
        raise HTTPException(422, "Resolução é obrigatória para resolver o chamado")
    resolvido_em = (datetime.now(timezone.utc).isoformat()
                    if dados.status == Status.resolvido else
                    chamado.resolvido_em.isoformat() if chamado.resolvido_em else None)
    with _db() as conn:
        conn.execute(
            "UPDATE chamados SET status = ?, resolucao = ?, resolvido_em = ? WHERE id = ?",
            (dados.status.value, dados.resolucao or chamado.resolucao,
             resolvido_em, chamado_id))
    return _buscar_chamado(chamado_id)


@app.post("/chamados/{chamado_id}/comentarios", status_code=201, response_model=Comentario)
def comentar(chamado_id: int, dados: ComentarioIn,
             _auth: Usuario = Depends(usuario_autenticado)):
    _buscar_chamado(chamado_id)
    if _usuario_por_id(dados.autor_id) is None:
        raise HTTPException(404, "Autor não encontrado")
    agora = datetime.now(timezone.utc)
    with _db() as conn:
        cur = conn.execute(
            "INSERT INTO comentarios (chamado_id, autor_id, texto, criado_em) VALUES (?, ?, ?, ?)",
            (chamado_id, dados.autor_id, dados.texto, agora.isoformat()))
        comentario_id = cur.lastrowid
    return Comentario(id=comentario_id, chamado_id=chamado_id, criado_em=agora,
                      **dados.model_dump())


@app.get("/chamados/{chamado_id}/comentarios", response_model=list[Comentario])
def listar_comentarios(chamado_id: int):
    _buscar_chamado(chamado_id)
    with _db() as conn:
        rows = conn.execute(
            "SELECT * FROM comentarios WHERE chamado_id = ? ORDER BY id",
            (chamado_id,)).fetchall()
    return [Comentario(id=r["id"], chamado_id=r["chamado_id"], autor_id=r["autor_id"],
                       texto=r["texto"],
                       criado_em=datetime.fromisoformat(r["criado_em"])) for r in rows]


@app.get("/metricas")
def metricas():
    with _db() as conn:
        por_status = dict(conn.execute(
            "SELECT status, COUNT(*) FROM chamados GROUP BY status").fetchall())
        por_categoria = dict(conn.execute(
            "SELECT categoria, COUNT(*) FROM chamados GROUP BY categoria").fetchall())
        resolvidos = conn.execute(
            "SELECT aberto_em, resolvido_em FROM chamados WHERE resolvido_em IS NOT NULL"
        ).fetchall()
        abertos = conn.execute(
            "SELECT prazo_sla FROM chamados WHERE status NOT IN ('resolvido', 'fechado')"
        ).fetchall()
    tempos = [(datetime.fromisoformat(r["resolvido_em"])
               - datetime.fromisoformat(r["aberto_em"])).total_seconds() / 3600
              for r in resolvidos]
    agora = datetime.now(timezone.utc)
    return {
        "chamados_por_status": por_status,
        "chamados_por_categoria": por_categoria,
        "tempo_medio_resolucao_horas": round(sum(tempos) / len(tempos), 2) if tempos else None,
        "sla_vencidos": sum(1 for r in abertos
                            if agora > datetime.fromisoformat(r["prazo_sla"])),
    }


@app.get("/", response_class=HTMLResponse)
def pagina_inicial():
    return """<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sistema de Chamados Técnicos</title>
<style>body{font-family:system-ui,sans-serif;margin:0;background:#0f172a;color:#e2e8f0}
main{max-width:860px;margin:0 auto;padding:28px 18px}h1{font-size:26px;margin:0 0 6px}
p{color:#94a3b8}.card{background:#1e293b;border:1px solid #334155;border-radius:14px;
padding:16px;margin:14px 0}table{width:100%;border-collapse:collapse;font-size:14px}
td,th{padding:8px 6px;border-bottom:1px solid #334155;text-align:left}
.pill{display:inline-block;padding:2px 10px;border-radius:999px;background:#164e63;font-size:12px}
a{color:#38bdf8}button{background:#0284c7;color:#fff;border:0;border-radius:10px;
padding:10px 16px;font-size:15px;cursor:pointer}input,select{padding:9px;border-radius:8px;
border:1px solid #334155;background:#0f172a;color:#e2e8f0;width:100%;margin:4px 0 10px}
label{font-size:13px;color:#94a3b8}.vencido{color:#f87171;font-weight:700}</style></head>
<body><main>
<h1>Sistema de Gestão de Chamados Técnicos</h1>
<p>API REST em Python/FastAPI com autenticação, SLA por prioridade, máquina de estados,
persistência em banco de dados e testes automatizados. Documentação interativa em
<a href="/docs">/docs</a> · métricas em <a href="/metricas">/metricas</a>.</p>
<div class="card"><h2>Chamados</h2><div id="lista">Carregando…</div></div>
<div class="card"><h2>Abrir chamado (demonstração)</h2>
<label>E-mail</label><input id="email" value="demo@empresa.com">
<label>Senha</label><input id="senha" type="password" value="senha123">
<label>Título</label><input id="titulo" value="Impressora do setor financeiro não imprime">
<label>Prioridade</label><select id="prioridade">
<option value="baixa">baixa (SLA 72h)</option><option value="media" selected>média (SLA 24h)</option>
<option value="alta">alta (SLA 8h)</option><option value="critica">crítica (SLA 4h)</option></select>
<button onclick="abrir()">Entrar e abrir chamado</button>
<p id="msg"></p></div>
<script>
async function carregar(){
  const r=await fetch('/chamados'); const dados=await r.json();
  document.getElementById('lista').innerHTML = dados.length ?
   '<table><tr><th>#</th><th>Título</th><th>Prioridade</th><th>Status</th><th>Prazo SLA</th></tr>'+
   dados.map(c=>`<tr><td>${c.id}</td><td>${c.titulo}</td><td><span class="pill">${c.prioridade}</span></td>
   <td>${c.status}</td><td class="${c.sla_vencido?'vencido':''}">${new Date(c.prazo_sla).toLocaleString('pt-BR')}${c.sla_vencido?' (vencido)':''}</td></tr>`).join('')+'</table>'
   : 'Nenhum chamado ainda. Abra o primeiro abaixo.';
}
async function abrir(){
  const email=document.getElementById('email').value, senha=document.getElementById('senha').value;
  let r=await fetch('/usuarios',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({nome:'Usuário Demo',email,senha,papel:'tecnico'})});
  let usuario=await r.json();
  if(r.status===409){ const lista=await (await fetch('/usuarios')).json();
    usuario=lista.find(u=>u.email===email); }
  const login=await (await fetch('/auth/login',{method:'POST',
    headers:{'Content-Type':'application/json'},body:JSON.stringify({email,senha})})).json();
  const chamado=await (await fetch('/chamados',{method:'POST',
    headers:{'Content-Type':'application/json','Authorization':'Bearer '+login.access_token},
    body:JSON.stringify({titulo:document.getElementById('titulo').value,
      descricao:'Chamado aberto pela página de demonstração.',
      prioridade:document.getElementById('prioridade').value,
      solicitante_id:usuario.id,tecnico_id:usuario.id})})).json();
  document.getElementById('msg').textContent =
    'Chamado #'+chamado.id+' aberto com SLA até '+new Date(chamado.prazo_sla).toLocaleString('pt-BR');
  carregar();
}
carregar();
</script></main></body></html>"""
