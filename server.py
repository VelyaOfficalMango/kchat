#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
KChat v4 — серверная часть (Python + aiohttp + WebSocket).

Новое в v4:
  * ПРИВАТНОСТЬ: в init уходят только чаты с сообщениями (общий, «Избранное»,
    подписные каналы и личные диалоги, в которых уже есть переписка).
    Пустые диалоги и чужие боты больше не видны в списке чатов.
  * Каналы: создание (владелец публикует, остальные читают), подписка/отписка,
    удаление владельцем или админом. Лимит: 1 канал бесплатно, 10 — премиум.
  * Админ-панель по адресу /admins с секретным ключом
    (KCHAT_ADMIN_KEY, сессия 2 часа, задержка при неверном ключе).
  * Конструктор ботов KBots: создание/автоответ/удаление из чата-конструктора.
  * Премиум-функции: bio (описание профиля), длинные сообщения, лимиты ботов/каналов.

Исправления v5.1 (KBots):
  * Подстановка переменных работает в ОБОИХ форматах: {имя} и {{имя}} —
    включая текст сообщений, значения шагов и URL шага «HTTP»
    (раньше URL не подставлялся вовсе: уходил литеральный {переменная}).
  * Если HTTP-ответ — корректный JSON, он сохраняется без префикса,
    и к полям можно обращаться: {resp.country}, {{resp.main.ip}}, {resp.0}.
  * Подставленные значения в URL экранируются (percent-encoding),
    а итоговый URL повторно проверяется на внутренние адреса (SSRF).

Новое в v5.2:
  * ЮЗЕРНЕЙМЫ: у каждого аккаунта — уникальный @username (латиница/цифры/_,
    3–20 символов), задаётся в профиле или при регистрации; виден в профилях,
    списках и поиске; @username в сообщениях подсвечивается как упоминание.
  * Новый шаг бота «json»: собирает JSON-объект из пар «ключ-значение»
    (значения с подстановкой {переменная}, ключи вида user.name создают
    вложенность) или красиво форматирует уже готовый JSON из переменной.
  * Триггеры бота с «/» срабатывают и без слэша («/ip» ловит и «ip 8.8.8.8»).
  * Таймаут HTTP-шага настраивается (KCHAT_HTTP_TIMEOUT, по умолч. 6 сек).
  * Мелкие исправления: лимит реакций проверяется до изменения,
    дедупликация валидации имён переменных (VARNAME_RE).

Новое в v6 (KBots-граф):
  * СЦЕНАРИИ-ГРАФЫ: сценарий можно задать узлами и связями (nodes+edges),
    как в визуальном конструкторе. Исполнение идёт от узла «start» по связям;
    у условия «if» два выхода (then/else). Старые списки шагов работают как раньше.
  * Новые шаги: «rand» (случайное число), «math» (арифметика над числами
    и переменными), «time» (текущие дата и время).
  * Автоматические переменные: {user} — имя автора сообщения, {user_id} — его ID.
  * Кастомизация ботов: эмодзи-аватар и цвет бота задаются в настройках.

Запуск:  pip install aiohttp && python server.py   (порт: KCHAT_PORT, по умолч. 8080)
"""

import asyncio
import hashlib
import ipaddress
import json
import os
import random
import re
import secrets
import time
import uuid
from urllib.parse import quote, urlparse

import aiohttp
from aiohttp import web, WSMsgType

HOST = os.environ.get("KCHAT_HOST", "0.0.0.0")
PORT = int(os.environ.get("KCHAT_PORT", "8080"))

ROOT = os.path.dirname(os.path.abspath(__file__))
# На Amvera Cloud (/data — постоянное хранилище платформы) и локально — рядом с кодом
if os.environ.get("KCHAT_DATA"):
    DATA_DIR = os.environ["KCHAT_DATA"]
elif os.environ.get("AMVERA"):
    DATA_DIR = "/data/kchat"
else:
    DATA_DIR = os.path.join(ROOT, "data")
USERS_FILE = os.path.join(DATA_DIR, "users.json")
HISTORY_FILE = os.path.join(DATA_DIR, "history.json")
CHANNELS_FILE = os.path.join(DATA_DIR, "channels.json")

ADMIN_KEY = os.environ.get("KCHAT_ADMIN_KEY", "kchat-admin")
ADMIN_SESSION_TTL = 2 * 3600  # сессия админ-панели живёт 2 часа

MAX_TEXT_PREMIUM = 4096
MAX_TEXT_FREE = 1000
MAX_MEDIA = 2_600_000
MAX_REACTIONS = 16
HISTORY_LIMIT = 2000
TOKEN_TTL = 30 * 86400
PBKDF2_ITERS = 100_000

RATE_MSG = (20, 10)
RATE_OTHER = (60, 10)

BOT_LIMIT_FREE = 2
BOT_LIMIT_PREMIUM = 10
CHANNEL_LIMIT_FREE = 1
CHANNEL_LIMIT_PREMIUM = 10

# --- конструктор ботов KBots v6 ---
STEP_TYPES = {"msg", "ask", "var", "if", "http", "db", "json", "rand", "math", "time"}
GRAPH_NODE_TYPES = STEP_TYPES | {"start"}   # узлы графа: шаги + «start»
MAX_SCENARIOS = 10
MAX_STEPS = 20          # шагов в одном списке
MAX_NESTING = 3         # глубина вложенных условий
MAX_DB_KEYS = 50
MAX_BOT_TEXT = 500
HTTP_TIMEOUT = int(os.environ.get("KCHAT_HTTP_TIMEOUT", "6"))  # сек на HTTP-шаг бота
SESSION_TTL = 600       # сессия диалога с ботом живёт 10 минут
VARNAME_RE = re.compile(r"[A-Za-zА-Яа-яЁё0-9_]{1,24}")  # имена переменных бота
MAX_JSON_ROWS = 16      # полей в одном шаге «json»
MAX_NODES = 40          # узлов в графе сценария
MAX_EDGES = 60          # связей в графе
GRAPH_BUDGET = 150      # предел шагов исполнения графа (защита от циклов)
NODE_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,16}")
GRAPH_PORTS = {"next", "then", "else"}
MATH_OPS = {"+", "-", "*", "/", "×", "÷"}
BOT_EMOJIS = ("🤖", "🐱", "🐶", "🦊", "🐼", "🐸", "🦄", "🐧", "🐙", "🦉",
              "👾", "🎮", "🚀", "⭐", "🔥", "💎", "🎯", "🎨", "⚡", "🍀",
              "🍩", "☕", "🎵", "💡")

# --- юзернеймы (@username) ---
USERNAME_RE = re.compile(r"[a-z0-9_]{3,20}")
RESERVED_USERNAMES = {"admin", "support", "kchat", "kbot", "here", "all", "system", "me"}
# Подстановка переменных: поддерживаются обе формы — {имя} и {{имя}},
# а также доступ к полям JSON-ответа: {resp.country} / {{resp.main.ip}} / {resp.0}
VAR_RE = re.compile(r"\{\{\s*([^{}\n]+?)\s*\}\}|\{\s*([A-Za-zА-Яа-яЁё0-9_.]{1,48})\s*\}")

COLORS = ["#e17076", "#7bc862", "#e5ca77", "#65aadd", "#a695e7", "#ee7aae"]
ALLOWED_REACTIONS = {"❤️", "👍", "👎", "😂", "😮", "😢", "🔥", "🎉"}
ADMIN_FIELDS = {"premium", "spamblock", "banned"}

# ------------------------------------------------------------------ состояние
users = {}         # id -> запись пользователя или бота
channels = {}      # id -> {id, title, desc, owner, subs:[uid], created}
sockets = {}       # id -> set[WebSocketResponse]
messages = {}      # chat_id -> [msg, ...]
last_read = {}     # chat_id -> {user_id: ts}
rate = {}          # user_id -> [ts, ...]
admin_sessions = {}  # token -> ts (виртуальные сессии /admins)
bot_sessions = {}  # (bot_id, chat) -> {"vars": dict, "queue": Queue, "ts": ts}
_dirty = False
_tasks = set()


def mark_dirty():
    global _dirty
    _dirty = True


def now():
    return int(time.time())


# ------------------------------------------------------------------ пароли
def hash_password(pw, salt):
    h = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"),
                            bytes.fromhex(salt), PBKDF2_ITERS)
    return h.hex()


def make_password(pw):
    salt = secrets.token_hex(16)
    return {"salt": salt, "hash": hash_password(pw, salt)}


def check_password(u, pw):
    rec = u.get("password")
    if not rec:
        return False
    return secrets.compare_digest(hash_password(pw, rec["salt"]), rec["hash"])


# ------------------------------------------------------------------ чаты и приватность
def dm_chat(a, b):
    x, y = sorted((a, b))
    return "dm:%s:%s" % (x, y)


def chat_participants(chat):
    """Кому ДОСТУПЕН этот чат (для рассылки и проверки прав)."""
    if chat == "general":
        return [i for i, u in users.items() if not u.get("banned")]
    if chat.startswith("saved:"):
        return [chat[6:]] if chat[6:] in users and not users[chat[6:]].get("banned") else []
    if chat.startswith("dm:"):
        parts = chat.split(":")
        if len(parts) == 3 and parts[1] in users and parts[2] in users \
                and not users[parts[1]].get("banned") and not users[parts[2]].get("banned"):
            return [parts[1], parts[2]]
    if chat.startswith("ch:"):
        c = channels.get(chat[3:])
        if c:
            return [c["owner"]] + [s for s in c["subs"] if s in users
                                   and not users[s].get("banned")]
    return []


def authorized_chats(uid):
    """Чаты, в которых uid имеет право писать/читать (даже если пока пуст)."""
    chats = {"general", "saved:" + uid}
    for other, ou in users.items():
        if other != uid and not ou.get("banned"):
            chats.add(dm_chat(uid, other))
    for cid, c in channels.items():
        if uid == c["owner"] or uid in c["subs"]:
            chats.add("ch:" + cid)
    return chats


def listed_chats(uid):
    """Чаты, которые показываются в списке: с сообщениями + подписные каналы."""
    out = ["general", "saved:" + uid]
    for cid, c in channels.items():
        if uid == c["owner"] or uid in c["subs"]:
            out.append("ch:" + cid)
    for other, ou in users.items():
        if other != uid and not ou.get("banned"):
            d = dm_chat(uid, other)
            if messages.get(d):
                out.append(d)
    return out


def public_user(u):
    return {
        "id": u["id"],
        "name": u["name"],
        "color": u["color"],
        "online": bool(sockets.get(u["id"])) or bool(u.get("is_bot")),
        "last_seen": u["last_seen"],
        "premium": bool(u.get("premium")),
        "admin": bool(u.get("admin")),
        "banned": bool(u.get("banned")),
        "spamblock": bool(u.get("spamblock")),
        "is_bot": bool(u.get("is_bot")),
        "owner": u.get("owner"),
        "bot_reply": u.get("bot_reply", ""),
        "bio": u.get("bio", ""),
        "username": u.get("username", ""),
        "emoji": u.get("emoji", ""),
    }


def public_channel(c, viewer=None):
    return {"id": c["id"], "title": c["title"], "desc": c["desc"],
            "owner": c["owner"], "subs": len(c["subs"]), "created": c["created"],
            "subscribed": viewer in c["subs"] if viewer else None}


def trim(chat):
    arr = messages.get(chat)
    if arr and len(arr) > HISTORY_LIMIT:
        del arr[: len(arr) - HISTORY_LIMIT]


def add_service(chat, text):
    msg = {"id": uuid.uuid4().hex, "chat": chat, "service": True,
           "text": text, "ts": now(), "reactions": {}}
    messages.setdefault(chat, []).append(msg)
    trim(chat)
    mark_dirty()
    return msg


def clean_text(s, limit):
    s = "".join(ch for ch in str(s or "") if ord(ch) >= 32 or ch == "\n")[:limit]
    return "\n".join(line.strip() for line in s.split("\n")).strip()


# ------------------------------------------------------------------ рейт-лимит
def rate_ok(uid, kind):
    n, window = RATE_MSG if kind == "msg" else RATE_OTHER
    t = time.monotonic()
    lst = [x for x in rate.get(uid, []) if t - x < window]
    if len(lst) >= n:
        rate[uid] = lst
        return False
    lst.append(t)
    rate[uid] = lst
    if len(rate) > 1000 and len(rate) > len(users) * 4:
        for k in [k for k in rate if k not in users]:
            del rate[k]
    return True


# ------------------------------------------------------------------ websocket
async def safe_send(ws, payload):
    try:
        await ws.send_str(json.dumps(payload, ensure_ascii=False))
    except Exception:
        pass


def fanout(recipients, payload):
    for uid in {r for r in recipients if r in sockets}:
        for ws in list(sockets[uid]):
            task = asyncio.ensure_future(safe_send(ws, payload))
            _tasks.add(task)
            task.add_done_callback(_tasks.discard)


def broadcast_all(payload):
    fanout(list(users.keys()), payload)


def broadcast_presence(u, online):
    fanout([x for x in users if x != u["id"]],
           {"type": "presence", "user": u["id"], "online": online,
            "last_seen": u["last_seen"]})


def build_init(u):
    chats = listed_chats(u["id"])
    return {
        "type": "init",
        "me": public_user(u),
        "users": [public_user(x) for x in users.values()],
        "channels": [public_channel(c, u["id"]) for c in channels.values()],
        "messages": {c: messages.get(c, []) for c in chats},
        "last_read": {c: last_read.get(c, {}) for c in chats},
    }


def find_by_token(token):
    # 1) сессия админ-панели /admins
    ts = admin_sessions.get(token)
    if ts is not None:
        if now() - ts < ADMIN_SESSION_TTL:
            admin_sessions[token] = now()
            return {"id": "__admin__", "name": "AdminPanel", "color": "#3390ec",
                    "tokens": {}, "last_seen": 0, "premium": False,
                    "admin": True, "banned": False, "spamblock": False,
                    "is_bot": False, "owner": None}
        admin_sessions.pop(token, None)
    # 2) обычный пользователь
    for u in users.values():
        t = u["tokens"].get(token)
        if t is not None:
            if now() - t < TOKEN_TTL:
                u["tokens"][token] = now()
                return u
            u["tokens"].pop(token, None)
            mark_dirty()
    return None


def find_msg(chat, mid):
    for m in messages.get(chat, []):
        if m.get("id") == mid:
            return m
    return None


def post_message(u, chat, text, media=None, reply=None, temp=""):
    """Сохраняет сообщение и доставляет его участникам РОВНО один раз."""
    msg = {"id": uuid.uuid4().hex, "chat": chat, "from": u["id"],
           "name": u["name"], "ts": now(), "text": text,
           "media": media, "reply": reply, "reactions": {}}
    messages.setdefault(chat, []).append(msg)
    trim(chat)
    mark_dirty()
    fanout(chat_participants(chat), {"type": "msg", "temp": str(temp or ""), "msg": msg})
    return msg


# ------------------------------------------------------------------ боты v5
def lookup_var(v, key):
    """Значение переменной по имени; поддерживает поля JSON-ответа.

    Если в переменной лежит JSON (например, ответ HTTP-шага), к его полям
    можно обратиться так: {resp.country}, {{resp.main.ip}}, для массивов — {resp.0}.
    Путь может быть любой глубины: {data.a.b.c}.
    """
    parts = key.split(".")
    val = v.get(parts[0])
    for seg in parts[1:]:
        if isinstance(val, str) and val[:1] in "[{":
            try:
                val = json.loads(val)
            except ValueError:
                return None
        if isinstance(val, dict):
            val = val.get(seg)
        elif isinstance(val, list) and seg.isdigit():
            i = int(seg)
            val = val[i] if i < len(val) else None
        else:
            return None
    if isinstance(val, bool):
        val = "true" if val else "false"
    elif isinstance(val, (dict, list)):
        val = json.dumps(val, ensure_ascii=False)
    elif val is not None:
        val = str(val)
    return val


def subst(text, v, url=False):
    """Подстановка {переменная} или {{переменная}} в текст шага.

    Неизвестная переменная заменяется пустой строкой. В режиме url=True
    подставленные значения экранируются (percent-encoding), чтобы пробелы,
    кириллица и спецсимволы в переменных не ломали URL запроса.
    """
    def rep(m):
        key = (m.group(1) if m.group(1) is not None else m.group(2) or "").strip()
        val = lookup_var(v, key)
        if val is None:
            return ""
        val = str(val)
        return quote(val, safe="") if url else val
    out = VAR_RE.sub(rep, str(text or ""))
    if url:
        # экранируем и литеральные пробелы/кириллицу самого шаблона,
        # не трогая зарезервированные символы URL и уже готовые %XX
        out = quote(out, safe=":/?#[]@!$&'()*+,;=%")
    return out


def valid_url(url):
    """Только http(s) и не внутренние адреса (защита от SSRF)."""
    try:
        p = urlparse(str(url))
        if p.scheme not in ("http", "https") or not p.hostname:
            return False
        host = p.hostname
        if host in ("localhost", "0.0.0.0") or host.endswith(".local"):
            return False
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified:
            return False
    except ValueError:
        pass  # доменное имя — разрешаем (резолв не проверяем)
    except Exception:
        return False
    return True


def truthy(x):
    return str(x).lower() in ("yes", "true", "1", "да")


def _num_field(st, key, default):
    """Целое число из поля шага, безопасный диапазон."""
    try:
        n = int(float(str(st.get(key, default)).replace(",", ".")))
    except (TypeError, ValueError):
        n = default
    return max(-10**9, min(10**9, n))


def _step_fields(t, st, out):
    """Общая валидация полей шага (для списков шагов и для узлов графа).

    Заполняет out нормализованными полями; возвращает False, если шаг некорректен.
    """
    if t in ("msg", "ask"):
        out["text"] = clean_text(st.get("text"), MAX_BOT_TEXT)
        if t == "msg" and not out["text"]:
            return False
    if t in ("ask", "var", "if"):
        v = clean_text(st.get("var"), 24)
        if not VARNAME_RE.fullmatch(v or ""):
            return False
        out["var"] = v
    if t in ("var", "if", "db"):
        out["value"] = clean_text(st.get("value"), MAX_BOT_TEXT)
    if t == "http":
        url = clean_text(st.get("url"), 300)
        if not valid_url(url):
            return False
        out["url"] = url
        v = clean_text(st.get("var"), 24) or "resp"
        if not VARNAME_RE.fullmatch(v):
            return False
        out["var"] = v
    if t == "db":
        mode = st.get("mode") if st.get("mode") in ("set", "get", "del") else "set"
        out["mode"] = mode
        k = clean_text(st.get("key"), 32)
        if not k:
            return False
        out["key"] = k
        if mode == "get":
            v = clean_text(st.get("var"), 24)
            if not VARNAME_RE.fullmatch(v or ""):
                return False
            out["var"] = v
    if t == "json":
        out["pretty"] = truthy(st.get("pretty"))
        src = clean_text(st.get("src"), 24)
        if src and not VARNAME_RE.fullmatch(src):
            return False
        out["src"] = src
        rows_raw = st.get("rows")
        if not isinstance(rows_raw, list):
            rows_raw = []
        rows = []
        for row in rows_raw[:MAX_JSON_ROWS]:
            if not isinstance(row, dict):
                continue
            k = clean_text(row.get("k"), 64)
            if not k:
                continue
            rows.append({"k": k, "v": clean_text(row.get("v"), MAX_BOT_TEXT)})
        out["rows"] = rows
        var = clean_text(st.get("var"), 24) or "json"
        if not VARNAME_RE.fullmatch(var):
            return False
        out["var"] = var
    if t == "rand":
        out["min"] = _num_field(st, "min", 1)
        out["max"] = _num_field(st, "max", 10)
        if out["min"] > out["max"]:
            out["min"], out["max"] = out["max"], out["min"]
        v = clean_text(st.get("var"), 24) or "rand"
        if not VARNAME_RE.fullmatch(v):
            return False
        out["var"] = v
    if t == "math":
        out["a"] = clean_text(st.get("a"), 40) or "0"
        out["b"] = clean_text(st.get("b"), 40) or "0"
        op = str(st.get("op") or "+").strip()
        out["op"] = op if op in MATH_OPS else "+"
        v = clean_text(st.get("var"), 24) or "calc"
        if not VARNAME_RE.fullmatch(v):
            return False
        out["var"] = v
    if t == "time":
        v = clean_text(st.get("var"), 24) or "time"
        if not VARNAME_RE.fullmatch(v):
            return False
        out["var"] = v
    return True


def _if_op(st):
    return st.get("op") if st.get("op") in ("==", "!=", "содержит") else "=="


def validate_step(st, depth):
    """Рекурсивная валидация шага сценария. Возвращает нормализованный шаг или None."""
    if not isinstance(st, dict) or st.get("t") not in STEP_TYPES:
        return None
    t = st["t"]
    out = {"t": t}
    if not _step_fields(t, st, out):
        return None
    if t == "if":
        if depth >= MAX_NESTING:
            return None
        out["op"] = _if_op(st)
        then, else_ = [], []
        for s in (st.get("then") or [])[:MAX_STEPS]:
            v2 = validate_step(s, depth + 1)
            if v2:
                then.append(v2)
        for s in (st.get("else") or [])[:MAX_STEPS]:
            v2 = validate_step(s, depth + 1)
            if v2:
                else_.append(v2)
        out["then"] = then
        out["else"] = else_
    return out


def validate_node(st):
    """Валидация узла графа: {id, t, x, y, ...поля} или None."""
    if not isinstance(st, dict) or st.get("t") not in GRAPH_NODE_TYPES:
        return None
    t = st["t"]
    nid = str(st.get("id") or "")[:16]
    if not NODE_ID_RE.fullmatch(nid):
        return None
    out = {"id": nid, "t": t}
    try:
        out["x"] = max(0, min(4000, int(st.get("x") or 0)))
        out["y"] = max(0, min(4000, int(st.get("y") or 0)))
    except (TypeError, ValueError):
        out["x"] = out["y"] = 0
    if t == "start":
        return out
    if not _step_fields(t, st, out):
        return None
    if t == "if":
        out["op"] = _if_op(st)
    return out


def validate_graph(g):
    """Валидация графа сценария: (nodes, edges) или None.

    Узлы уникальны и их не больше MAX_NODES; ровно один узел «start»;
    связи ссылаются на существующие узлы, у условия допустимы выходы
    then/else, у остальных узлов — next; у каждого выхода одна связь.
    """
    if not isinstance(g, dict):
        return None
    raw_nodes = g.get("nodes")
    raw_edges = g.get("edges")
    if not isinstance(raw_nodes, list) or not isinstance(raw_edges, list):
        return None
    if not raw_nodes:
        return None
    nodes, ids = [], set()
    for st in raw_nodes[:MAX_NODES]:
        n = validate_node(st)
        if not n:
            continue
        if n["id"] in ids:
            return None  # дубликат id — граф некорректен целиком
        ids.add(n["id"])
        nodes.append(n)
    if not nodes or sum(1 for n in nodes if n["t"] == "start") != 1:
        return None
    by_id = {n["id"]: n for n in nodes}
    edges, seen_ports = [], set()
    for e in raw_edges[:MAX_EDGES]:
        if not isinstance(e, dict):
            continue
        src = str(e.get("from") or "")[:16]
        dst = str(e.get("to") or "")[:16]
        if src not in ids or dst not in ids:
            continue
        node = by_id[src]
        port = e.get("port") if e.get("port") in GRAPH_PORTS else "next"
        allowed = {"then", "else"} if node["t"] == "if" else {"next"}
        if port not in allowed or (src, port) in seen_ports:
            continue
        seen_ports.add((src, port))
        edges.append({"from": src, "port": port, "to": dst})
    return nodes, edges


def validate_cfg(cfg):
    """Нормализация конфига бота: dict с welcome/desc/scenarios/emoji/color."""
    if not isinstance(cfg, dict):
        return None
    welcome = clean_text(cfg.get("welcome"), MAX_BOT_TEXT)
    desc = clean_text(cfg.get("desc"), 140)
    scenarios = []
    raw = cfg.get("scenarios")
    if not isinstance(raw, list):
        raw = []
    for sc in raw[:MAX_SCENARIOS]:
        if not isinstance(sc, dict):
            continue
        name = clean_text(sc.get("name"), 32)
        trig = clean_text(sc.get("trigger"), 32)
        if not name or not trig:
            continue
        steps = []
        for s in (sc.get("steps") or [])[:MAX_STEPS]:
            v = validate_step(s, 0)
            if v:
                steps.append(v)
        sc_out = {"id": str(sc.get("id") or uuid.uuid4().hex[:8])[:16],
                  "name": name, "trigger": trig, "steps": steps}
        g = validate_graph(sc.get("graph"))
        if g:
            # граф — канонический формат: сохраняем его, список шагов сбрасываем
            sc_out["graph"] = {"nodes": g[0], "edges": g[1]}
            sc_out["steps"] = []
        scenarios.append(sc_out)
    emoji = str(cfg.get("emoji") or "")
    color = str(cfg.get("color") or "")
    return {"welcome": welcome, "desc": desc, "scenarios": scenarios,
            "emoji": emoji if emoji in BOT_EMOJIS else None,
            "color": color if color in COLORS else None}


def get_session(bid, chat):
    key = (bid, chat)
    s = bot_sessions.get(key)
    if s is None:
        s = {"vars": {}, "queue": asyncio.Queue(), "ts": now(),
             "waiting": False, "gen": 0}
        bot_sessions[key] = s
    s["ts"] = now()
    return s


def bot_db(b):
    db = b.setdefault("db", {})
    if len(db) > MAX_DB_KEYS:
        for k in list(db.keys())[: len(db) - MAX_DB_KEYS]:
            del db[k]
    return db


def set_json_path(d, parts, val):
    """Кладёт val в словарь по пути ['user', 'name'] — создаёт вложенность."""
    cur = d
    for p in parts[:-1]:
        nxt = cur.get(p)
        if not isinstance(nxt, dict):
            nxt = {}
            cur[p] = nxt
        cur = nxt
    cur[parts[-1]] = val


async def http_get(url):
    """GET-запрос из шага «HTTP».

    Если тело ответа — корректный JSON, он сохраняется без префикса
    в компактном виде, и к его полям можно обращаться как {имя.поле}.
    Иначе возвращается строка «HTTP <код>: <тело>».
    """
    try:
        to = aiohttp.ClientTimeout(total=HTTP_TIMEOUT)
        async with aiohttp.ClientSession(timeout=to) as sess:
            async with sess.get(url, allow_redirects=False,
                                headers={"User-Agent": "KChat-Bot/5",
                                         "Accept": "application/json, text/*;q=0.9, */*;q=0.8"}) as r:
                status = r.status
                body = await r.content.read(8000)
        text = body.decode("utf-8", "replace").strip()
        try:
            data = json.loads(text)
        except ValueError:
            data = None
        if isinstance(data, (dict, list)):
            return json.dumps(data, ensure_ascii=False, separators=(",", ":"))
        return "HTTP %d: %s" % (status, text)
    except asyncio.TimeoutError:
        return "Ошибка запроса: таймаут (%d сек)" % HTTP_TIMEOUT
    except Exception as e:
        return "Ошибка запроса: %s" % type(e).__name__


def calc_math(a_raw, b_raw, op, v):
    """Арифметика шага «math»: операнды — числа или {переменные}."""
    def num(x):
        x = subst(x, v).replace(",", ".").strip()
        try:
            return float(x)
        except ValueError:
            return None
    a, b = num(a_raw), num(b_raw)
    if a is None or b is None:
        return "Ошибка: в выражении не число"
    if op == "+":
        r = a + b
    elif op == "-":
        r = a - b
    elif op in ("*", "×"):
        r = a * b
    elif op in ("/", "÷"):
        if b == 0:
            return "Ошибка: деление на ноль"
        r = a / b
    else:
        return "Ошибка: неизвестная операция"
    if float(r).is_integer() and abs(r) < 10**15:
        return str(int(r))
    return str(round(r, 6))


async def exec_step(bot, chat, st, sess, gen):
    """Исполняет один шаг сценария.

    Возвращает порт перехода: 'then'/'else' для условия, 'stop' при
    прерывании (таймаут вопроса или запуск нового сценария), None — далее.
    """
    v = sess["vars"]
    t = st["t"]
    if t == "msg":
        post_message(bot, chat, clean_text(subst(st["text"], v), MAX_TEXT_PREMIUM))
    elif t == "ask":
        if st["text"]:
            post_message(bot, chat, clean_text(subst(st["text"], v), MAX_TEXT_PREMIUM))
        sess["waiting"] = True
        try:
            ans = await asyncio.wait_for(sess["queue"].get(), timeout=SESSION_TTL)
            v[st["var"]] = clean_text(str(ans), 500)
        except asyncio.TimeoutError:
            post_message(bot, chat, "Время ожидания ответа истекло.")
            return "stop"
        finally:
            sess["waiting"] = False
        if sess["gen"] != gen:
            return "stop"
    elif t == "var":
        v[st["var"]] = subst(st["value"], v)
    elif t == "if":
        cur = str(v.get(st["var"], ""))
        want = subst(st["value"], v)
        op = st["op"]
        cond = (want in cur) if op == "содержит" else (cur == want if op == "==" else cur != want)
        return "then" if cond else "else"
    elif t == "http":
        # подставляем переменные в URL (subst экранирует пробелы/кириллицу)
        # и ПОВТОРНО проверяем адрес: подставленное значение не должно
        # указывать на внутренние адреса (SSRF)
        url = subst(st["url"], v, url=True).strip()
        if valid_url(url):
            v[st["var"]] = await http_get(url)
        else:
            v[st["var"]] = ("Ошибка: URL запрещён после подстановки "
                            "(внутренние адреса недоступны)")
    elif t == "db":
        db = bot_db(bot)
        key = subst(st["key"], v).strip()  # в ключе тоже можно использовать переменные
        if st["mode"] == "set":
            if key:
                db[key] = subst(st["value"], v)[:500]
                mark_dirty()
                fanout([bot["owner"]], {"type": "bot_db", "id": bot["id"], "db": dict(db)})
        elif st["mode"] == "get":
            v[st["var"]] = db.get(key, "")
        elif st["mode"] == "del":
            db.pop(key, None)
            mark_dirty()
            fanout([bot["owner"]], {"type": "bot_db", "id": bot["id"], "db": dict(db)})
    elif t == "json":
        # формирование JSON: необязательный источник + пары «ключ-значение»
        data = {}
        if st.get("src"):
            raw = v.get(st["src"])
            if isinstance(raw, str) and raw[:1] in "[{":
                try:
                    data = json.loads(raw)
                except ValueError:
                    data = {}
        if not isinstance(data, dict):
            data = {}
        for row in st.get("rows", []):
            jkey = subst(row["k"], v).strip()
            if not jkey:
                continue
            jval = subst(row["v"], v)
            if isinstance(jval, str) and jval[:1] in "[{":
                # значение само является JSON — вставляем структурой
                try:
                    jval = json.loads(jval)
                except ValueError:
                    pass
            set_json_path(data, jkey.split("."), jval)
        if st.get("pretty"):
            v[st["var"]] = json.dumps(data, ensure_ascii=False, indent=2)
        else:
            v[st["var"]] = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    elif t == "rand":
        try:
            lo, hi = int(st["min"]), int(st["max"])
        except (TypeError, ValueError):
            lo, hi = 1, 10
        if lo > hi:
            lo, hi = hi, lo
        v[st["var"]] = str(random.randint(lo, hi))
    elif t == "math":
        v[st["var"]] = calc_math(st["a"], st["b"], st["op"], v)
    elif t == "time":
        v[st["var"]] = time.strftime("%d.%m.%Y %H:%M:%S")
    return None


async def run_scenario(bot, chat, scen, session, first=None, user=None):
    """Движок: исполняет шаги сценария — граф (узлы+связи) или список шагов.

    session["gen"] растёт при запуске нового сценария — старый прерывается,
    чтобы два сценария не писали в чат одновременно.
    Переменные сценария: {message} — текст пользователя, {user} — его имя,
    {user_id} — его ID.
    """
    v = session["vars"]
    if first is not None:
        v["message"] = first
    if isinstance(user, dict):
        v["user"] = clean_text(user.get("name"), 40)
        v["user_id"] = str(user.get("id") or "")[:24]
    gen = session["gen"]

    def step_after(t, port):
        # заметная пауза «печатает…» после видимых действий и ветвлений,
        # служебные шаги (переменные, математика) исполняются сразу
        return asyncio.sleep(0.25 if (t in ("msg", "ask") or port) else 0.02)

    g = scen.get("graph")
    if isinstance(g, dict) and g.get("nodes") and g.get("edges") is not None:
        nxt = {(e["from"], e["port"]): e["to"] for e in g["edges"]}
        nodes = {n["id"]: n for n in g["nodes"]}
        start = next((n["id"] for n in g["nodes"] if n["t"] == "start"), None)
        cur = nxt.get((start, "next")) if start else None
        budget = GRAPH_BUDGET
        try:
            while cur and budget > 0:
                if session["gen"] != gen:
                    return
                budget -= 1
                st = nodes.get(cur)
                if st is None:
                    break
                port = await exec_step(bot, chat, st, session, gen)
                if port == "stop":
                    return
                await step_after(st["t"], port)
                cur = nxt.get((cur, port if port in ("then", "else") else "next"))
            if budget <= 0:
                post_message(bot, chat,
                             "Остановлено: превышен лимит шагов графа "
                             "(похоже на замкнутый цикл без выхода).")
        except Exception as e:
            print("[kchat] ошибка графа бота %s: %s" % (bot["id"], e))
        return

    budget = [80]

    async def run_steps(steps):
        for st in steps:
            if session["gen"] != gen or budget[0] <= 0:
                return
            budget[0] -= 1
            port = await exec_step(bot, chat, st, session, gen)
            if port == "stop":
                return
            await step_after(st["t"], port)
            if port in ("then", "else"):
                await run_steps(st[port])

    try:
        await run_steps(scen["steps"])
    except Exception as e:
        print("[kchat] ошибка сценария бота %s: %s" % (bot["id"], e))


def bot_incoming(bot, chat, text, sender=None):
    """Сообщение пользователя боту: продолжить сессию или запустить сценарий."""
    key = (bot["id"], chat)
    s = bot_sessions.get(key)
    if s is not None and now() - s["ts"] < SESSION_TTL:
        s["ts"] = now()
        if s.get("waiting"):
            # бот ждёт ответ на «Вопрос» — передаём в текущий сценарий
            s["queue"].put_nowait(text)
            return
    low = str(text or "").lower()
    scen = None
    for sc in bot.get("scenarios", []):
        # триггер сравниваем без ведущего «/»: «/ip» срабатывает и на «ip 8.8.8.8»
        tr = str(sc.get("trigger", "")).lower().lstrip("/")
        if tr and (tr in low or ("/" + tr) in low):
            scen = sc
            break
    if scen is None:
        uname = clean_text((sender or {}).get("name") if isinstance(sender, dict) else "", 40)
        welcome = bot.get("welcome", "")
        if welcome:
            post_message(bot, chat, clean_text(
                subst(welcome, {"message": text, "user": uname}), MAX_TEXT_PREMIUM))
        else:
            trigs = ", ".join("/" + str(sc["trigger"]).lstrip("/") for sc in bot.get("scenarios", []))
            post_message(bot, chat, "Команда не найдена. Доступно: %s" % (trigs or "—"))
        return
    sess = get_session(bot["id"], chat)
    sess["gen"] += 1  # прерываем предыдущий сценарий, если ещё работал
    task = asyncio.ensure_future(
        run_scenario(bot, chat, scen, sess, first=str(text), user=sender))
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)


def trigger_bots(chat, sender_id, text):
    """Боты отвечают на сообщение (только в личных диалогах)."""
    if not chat.startswith("dm:"):
        return
    for p in chat_participants(chat):
        b = users.get(p)
        if not b or not b.get("is_bot") or p == sender_id or b.get("banned"):
            continue
        bot_incoming(b, chat, text, sender=users.get(sender_id))


# ------------------------------------------------------------------ события WS
def handle_event(u, data):
    t = data.get("type")
    uid = u["id"]

    if t == "msg":
        if not rate_ok(uid, "msg"):
            fanout([uid], {"type": "error",
                    "message": "Слишком много сообщений, подождите немного"})
            return
        if u.get("spamblock"):
            fanout([uid], {"type": "error",
                    "message": "Вы в спамблоке — отправка сообщений ограничена"})
            return
        chat = str(data.get("chat", ""))
        if chat.startswith("ch:"):
            c = channels.get(chat[3:])
            if not c or c["owner"] != uid or u.get("banned"):
                fanout([uid], {"type": "error",
                        "message": "Публиковать в канал может только владелец"})
                return
        elif chat not in authorized_chats(uid):
            fanout([uid], {"type": "error", "message": "Чат недоступен"})
            return
        limit = MAX_TEXT_PREMIUM if u.get("premium") else MAX_TEXT_FREE
        text = clean_text(data.get("text"), limit)
        media = data.get("media")
        if media is not None:
            if (not isinstance(media, str) or not media.startswith("data:image/")
                    or len(media) > MAX_MEDIA):
                fanout([uid], {"type": "error",
                        "message": "Фото слишком большое (макс. ~2 МБ)"})
                return
        if not text and not media:
            return
        reply = data.get("reply")
        rm = None
        if isinstance(reply, dict):
            rm = find_msg(chat, str(reply.get("id", ""))[:64])
            if rm and rm.get("service"):
                rm = None
        reply = None
        if rm:
            reply = {"id": rm["id"], "name": rm.get("name", ""),
                     "text": (rm.get("text") or "Фото")[:120]}
        msg = post_message(u, chat, text, media, reply,
                           temp=str(data.get("temp") or ""))
        trigger_bots(chat, uid, text)
        return

    if t == "typing":
        if not rate_ok(uid, "other") or u.get("spamblock"):
            return
        chat = str(data.get("chat", ""))
        if chat.startswith("ch:"):
            return  # в каналах «печатает…» не показывается
        if chat in authorized_chats(uid):
            fanout([p for p in chat_participants(chat) if p != uid],
                   {"type": "typing", "chat": chat,
                    "user": {"id": uid, "name": u["name"]}})
        return

    if t == "read":
        if not rate_ok(uid, "other"):
            return
        chat = str(data.get("chat", ""))
        if chat in authorized_chats(uid):
            ts = now()
            last_read.setdefault(chat, {})[uid] = ts
            mark_dirty()
            fanout([p for p in chat_participants(chat) if p != uid],
                   {"type": "read", "chat": chat, "user": uid, "ts": ts})
        return

    if t == "edit":
        if not rate_ok(uid, "other"):
            return
        chat = str(data.get("chat", ""))
        mid = str(data.get("id", ""))[:64]
        m = find_msg(chat, mid)
        if m and m.get("from") == uid and not m.get("service"):
            limit = MAX_TEXT_PREMIUM if u.get("premium") else MAX_TEXT_FREE
            new_text = clean_text(data.get("text"), limit)
            if new_text or m.get("media"):
                m["text"] = new_text
                m["edited"] = now()
                mark_dirty()
                fanout(chat_participants(chat),
                       {"type": "edit", "chat": chat, "msg": m})
        return

    if t == "del":
        if not rate_ok(uid, "other"):
            return
        chat = str(data.get("chat", ""))
        mid = str(data.get("id", ""))[:64]
        arr = messages.get(chat, [])
        for i, m in enumerate(arr):
            if m.get("id") == mid and m.get("from") == uid:
                del arr[i]
                mark_dirty()
                fanout(chat_participants(chat),
                       {"type": "del", "chat": chat, "id": mid})
                break
        return

    if t == "react":
        if not rate_ok(uid, "other"):
            return
        chat = str(data.get("chat", ""))
        mid = str(data.get("id", ""))[:64]
        emoji = str(data.get("emoji", ""))[:8]
        on = bool(data.get("on"))
        if chat not in authorized_chats(uid) or emoji not in ALLOWED_REACTIONS:
            return
        m = find_msg(chat, mid)
        if not m or m.get("service"):
            return
        m.setdefault("reactions", {})
        # лимит проверяем ДО изменения, иначе реакция попадёт в память без сохранения
        if len(m["reactions"]) >= MAX_REACTIONS and emoji not in m["reactions"]:
            return
        lst = m["reactions"].setdefault(emoji, [])
        if on:
            if uid not in lst:
                lst.append(uid)
        elif uid in lst:
            lst.remove(uid)
        if not lst:
            del m["reactions"][emoji]
        mark_dirty()
        fanout(chat_participants(chat),
               {"type": "react", "chat": chat, "id": mid,
                "reactions": m["reactions"]})
        return

    # ---- bio (премиум) ----
    if t == "bio":
        if not rate_ok(uid, "other"):
            return
        if not u.get("premium"):
            fanout([uid], {"type": "error",
                    "message": "Описание профиля — премиум-функция (★)"})
            return
        u["bio"] = clean_text(data.get("bio"), 140)
        mark_dirty()
        broadcast_all({"type": "user_updated", "user": public_user(u)})
        return

    # ---- юзернейм (@username) ----
    if t == "set_username":
        if not rate_ok(uid, "other"):
            return
        if u.get("is_bot"):
            return
        un = str(data.get("username") or "").strip().lstrip("@").lower()
        if not un:
            # пустое значение — убрать юзернейм
            u["username"] = ""
            mark_dirty()
            broadcast_all({"type": "user_updated", "user": public_user(u)})
            return
        if not USERNAME_RE.fullmatch(un) or un in RESERVED_USERNAMES:
            fanout([uid], {"type": "error", "message":
                    "Юзернейм: 3–20 символов, латиница/цифры/_ (имена admin, support, kchat… заняты)"})
            return
        if any(x.get("username") == un and x["id"] != uid for x in users.values()):
            fanout([uid], {"type": "error", "message": "Юзернейм @" + un + " уже занят"})
            return
        u["username"] = un
        mark_dirty()
        broadcast_all({"type": "user_updated", "user": public_user(u)})
        return

    # ---- создание бота ----
    if t == "bot_create":
        if not rate_ok(uid, "other"):
            return
        name = clean_text(data.get("name"), 20)
        if len(name) < 3:
            fanout([uid], {"type": "error",
                    "message": "Имя бота: от 3 до 20 символов"})
            return
        limit = BOT_LIMIT_PREMIUM if u.get("premium") else BOT_LIMIT_FREE
        mine = [x for x in users.values()
                if x.get("is_bot") and x.get("owner") == uid]
        if len(mine) >= limit:
            fanout([uid], {"type": "error",
                    "message": "Лимит ботов (%d). Премиум даёт больше ботов" % limit})
            return
        low = name.lower()
        if any(x["name"].lower() == low for x in users.values()):
            fanout([uid], {"type": "error", "message": "Имя занято"})
            return
        cfg = validate_cfg(data)
        bot = {"id": "b" + uuid.uuid4().hex[:10], "name": name,
               "color": cfg["color"] or COLORS[len(users) % len(COLORS)],
               "emoji": cfg["emoji"] or "",
               "tokens": {}, "last_seen": 0, "created": now(),
               "is_bot": True, "owner": uid,
               "welcome": cfg["welcome"], "desc": cfg["desc"], "scenarios": cfg["scenarios"],
               "db": {}, "password": None, "premium": False, "admin": False,
               "banned": False, "spamblock": False, "bio": "", "username": ""}
        users[bot["id"]] = bot
        mark_dirty()
        broadcast_all({"type": "user", "user": public_user(bot)})
        fanout([uid], {"type": "bot_created", "id": bot["id"], "name": name})
        return

    # ---- конфиг бота: получить / сохранить (конструктор KBots) ----
    if t == "bot_cfg_get":
        bid = str(data.get("id", ""))[:64]
        b = users.get(bid)
        if b and b.get("is_bot") and b.get("owner") == uid:
            fanout([uid], {"type": "bot_cfg", "id": bid,
                    "welcome": b.get("welcome", ""), "desc": b.get("desc", ""),
                    "scenarios": b.get("scenarios", []), "db": dict(b.get("db", {})),
                    "emoji": b.get("emoji", ""), "color": b.get("color", "")})
        return

    if t == "bot_cfg":
        if not rate_ok(uid, "other"):
            return
        bid = str(data.get("id", ""))[:64]
        b = users.get(bid)
        if not (b and b.get("is_bot") and b.get("owner") == uid):
            return
        cfg = validate_cfg(data)
        if cfg is None:
            fanout([uid], {"type": "error", "message": "Некорректный конфиг бота"})
            return
        b["welcome"], b["desc"], b["scenarios"] = cfg["welcome"], cfg["desc"], cfg["scenarios"]
        if cfg["emoji"] is not None:
            b["emoji"] = cfg["emoji"]
        if cfg["color"] is not None:
            b["color"] = cfg["color"]
        mark_dirty()
        fanout([uid], {"type": "bot_cfg", "id": bid,
                "welcome": b["welcome"], "desc": b["desc"],
                "scenarios": b["scenarios"], "db": dict(b.get("db", {})),
                "emoji": b.get("emoji", ""), "color": b.get("color", "")})
        return

    # ---- БД бота (владелец) ----
    if t in ("db_set", "db_del", "db_clear"):
        if not rate_ok(uid, "other"):
            return
        bid = str(data.get("id", ""))[:64]
        b = users.get(bid)
        if not (b and b.get("is_bot") and b.get("owner") == uid):
            return
        db = bot_db(b)
        if t == "db_set":
            k = clean_text(data.get("key"), 32)
            if k:
                db[k] = clean_text(data.get("value"), 500)
        elif t == "db_del":
            db.pop(clean_text(data.get("key"), 32), None)
        else:
            db.clear()
        mark_dirty()
        fanout([uid], {"type": "bot_db", "id": bid, "db": dict(db)})
        return

    # ---- удаление бота ----
    if t == "bot_delete":
        if not rate_ok(uid, "other"):
            return
        bid = str(data.get("id", ""))[:64]
        b = users.get(bid)
        if b and b.get("is_bot") and (b.get("owner") == uid or u.get("admin")):
            del users[bid]
            for key in [k for k in bot_sessions if k[0] == bid]:
                bot_sessions.pop(key, None)
            mark_dirty()
            broadcast_all({"type": "bot_deleted", "id": bid})
        return

    # ---- каналы ----
    if t == "ch_create":
        if not rate_ok(uid, "other"):
            return
        title = clean_text(data.get("title"), 50)
        desc = clean_text(data.get("desc"), 200)
        if len(title) < 2:
            fanout([uid], {"type": "error",
                    "message": "Название канала: от 2 до 50 символов"})
            return
        limit = CHANNEL_LIMIT_PREMIUM if u.get("premium") else CHANNEL_LIMIT_FREE
        mine = [c for c in channels.values() if c["owner"] == uid]
        if len(mine) >= limit:
            fanout([uid], {"type": "error",
                    "message": "Лимит каналов (%d). Премиум даёт до %d" % (limit, CHANNEL_LIMIT_PREMIUM)})
            return
        cid = uuid.uuid4().hex[:10]
        c = {"id": cid, "title": title, "desc": desc, "owner": uid,
             "subs": [uid], "created": now()}
        channels[cid] = c
        mark_dirty()
        broadcast_all({"type": "channel", "channel": public_channel(c)})
        fanout([uid], {"type": "ch_created", "id": cid, "title": title})
        return

    if t == "ch_join":
        if not rate_ok(uid, "other"):
            return
        c = channels.get(str(data.get("id", ""))[:16])
        if c and uid not in c["subs"] and not u.get("banned"):
            c["subs"].append(uid)
            mark_dirty()
            broadcast_all({"type": "channel_upd", "channel": public_channel(c)})
        return

    if t == "ch_leave":
        if not rate_ok(uid, "other"):
            return
        c = channels.get(str(data.get("id", ""))[:16])
        if c and uid in c["subs"] and uid != c["owner"]:
            c["subs"].remove(uid)
            mark_dirty()
            broadcast_all({"type": "channel_upd", "channel": public_channel(c)})
        return

    if t == "ch_delete":
        if not rate_ok(uid, "other"):
            return
        cid = str(data.get("id", ""))[:16]
        c = channels.get(cid)
        if c and (c["owner"] == uid or u.get("admin")):
            del channels[cid]
            messages.pop("ch:" + cid, None)
            mark_dirty()
            broadcast_all({"type": "channel_deleted", "id": cid})
        return

    # ---- админ-команды ----
    if t == "admin":
        if not u.get("admin"):
            fanout([uid], {"type": "error",
                    "message": "Только для администраторов"})
            return
        action = data.get("action")
        if action == "list":
            fanout([uid], {"type": "admin_state",
                    "users": [public_user(x) for x in users.values()],
                    "channels": [public_channel(c, uid) for c in channels.values()],
                    "limits": {"free": BOT_LIMIT_FREE, "premium": BOT_LIMIT_PREMIUM}})
            return
        if action == "set":
            tid = str(data.get("target", ""))[:64]
            field = str(data.get("field", ""))
            value = bool(data.get("value"))
            target = users.get(tid)
            if not target or field not in ADMIN_FIELDS:
                return
            if target.get("admin"):
                fanout([uid], {"type": "error",
                        "message": "Нельзя менять флаги администратора"})
                return
            target[field] = value
            mark_dirty()
            if field == "banned" and value:
                for ws in list(sockets.get(tid, [])):
                    asyncio.ensure_future(ws.close(code=4403, message=b"banned"))
                if target.get("is_bot"):
                    fanout([x for x in users if x != tid],
                           {"type": "bot_deleted", "id": tid})
                else:
                    fanout([x for x in users if x != tid],
                           {"type": "user_updated", "user": public_user(target)})
            else:
                broadcast_all({"type": "user_updated", "user": public_user(target)})
            return

    fanout([uid], {"type": "error", "message": "Неизвестная команда"})


async def ws_handler(request):
    ws = web.WebSocketResponse(heartbeat=25, max_msg_size=4 * 1024 * 1024)
    await ws.prepare(request)

    token = request.query.get("token", "")
    u = find_by_token(token)
    if u is None:
        await safe_send(ws, {"type": "auth-fail"})
        await ws.close(code=4401, message=b"bad token")
        return ws
    if u.get("banned"):
        await safe_send(ws, {"type": "error", "message": "Аккаунт заблокирован"})
        await ws.close(code=4403, message=b"banned")
        return ws

    admin_sess = u["id"] == "__admin__"
    sockets.setdefault(u["id"], set()).add(ws)
    if admin_sess:
        await safe_send(ws, {"type": "admin_state",
                             "users": [public_user(x) for x in users.values()],
                             "channels": [public_channel(c, u["id"]) for c in channels.values()],
                             "limits": {"free": BOT_LIMIT_FREE,
                                        "premium": BOT_LIMIT_PREMIUM}})
    else:
        await safe_send(ws, build_init(u))
        if not u.get("is_bot"):
            broadcast_presence(u, True)
    print("[kchat] + %s (онлайн: %d)" % (u["name"], sum(len(s) for s in sockets.values())))

    try:
        async for raw in ws:
            if raw.type == WSMsgType.TEXT:
                try:
                    data = json.loads(raw.data)
                except ValueError:
                    continue
                if isinstance(data, dict):
                    if admin_sess:
                        # сессия /admins может выполнять только admin-команды
                        if data.get("type") != "admin":
                            await safe_send(ws, {"type": "error",
                                    "message": "Сессия админ-панели ограничена admin-командами"})
                            continue
                    elif u.get("banned"):
                        break
                    try:
                        handle_event(u, data)
                    except Exception as e:
                        print("[kchat] ошибка обработки:", e)
            elif raw.type in (WSMsgType.ERROR, WSMsgType.CLOSE):
                break
    finally:
        conns = sockets.get(u["id"])
        if conns:
            conns.discard(ws)
            if not conns:
                sockets.pop(u["id"], None)
                if not admin_sess:
                    u["last_seen"] = now()
                    broadcast_presence(u, False)
                    mark_dirty()
        print("[kchat] - %s (онлайн: %d)" % (u["name"], sum(len(s) for s in sockets.values())))
    return ws


# ------------------------------------------------------------------ REST API
async def api_register(request):
    try:
        data = await request.json()
    except Exception:
        data = {}
    name = clean_text(data.get("name"), 20)
    password = str(data.get("password") or "")
    if not (2 <= len(name) <= 20):
        return web.json_response(
            {"error": "Имя должно быть от 2 до 20 символов"}, status=400)
    if not (4 <= len(password) <= 64):
        return web.json_response(
            {"error": "Пароль должен быть от 4 до 64 символов"}, status=400)
    username = str(data.get("username") or "").strip().lstrip("@").lower()
    if username and (not USERNAME_RE.fullmatch(username)
                     or username in RESERVED_USERNAMES
                     or any(x.get("username") == username for x in users.values())):
        return web.json_response(
            {"error": "Юзернейм занят или неверный (3–20 символов: a-z, 0-9, _)"}, status=400)

    low = name.lower()
    u = None
    for x in users.values():
        if x["name"].lower() == low:
            u = x
            break

    if u is None:
        u = {"id": uuid.uuid4().hex[:8], "name": name,
             "color": COLORS[len(users) % len(COLORS)],
             "tokens": {}, "last_seen": 0, "created": now(),
             "password": make_password(password),
             "premium": False, "admin": not any(x.get("admin") for x in users.values()),
             "banned": False, "spamblock": False,
             "is_bot": False, "owner": None, "bot_reply": "", "bio": "",
             "username": username}
        users[u["id"]] = u
        add_service("general", "%s присоединился к KChat" % name)
        mark_dirty()
        print("[kchat] регистрация: %s (админ: %s)" % (name, u["admin"]))
    elif not u.get("password"):
        u["password"] = make_password(password)
        mark_dirty()
        print("[kchat] аккаунт %s закреплён паролем" % name)
    else:
        return web.json_response({"error": "Имя занято"}, status=400)

    token = uuid.uuid4().hex
    u["tokens"][token] = now()
    prune_tokens(u)
    mark_dirty()
    return web.json_response({"token": token, "me": public_user(u)})


async def api_login(request):
    try:
        data = await request.json()
    except Exception:
        data = {}
    name = clean_text(data.get("name"), 20)
    password = str(data.get("password") or "")

    low = name.lower()
    u = None
    for x in users.values():
        if x["name"].lower() == low:
            u = x
            break
    if u is None:
        return web.json_response({"error": "Пользователь не найден"}, status=401)
    if u.get("banned"):
        return web.json_response({"error": "Аккаунт заблокирован"}, status=403)
    if not u.get("password"):
        return web.json_response(
            {"error": "У аккаунта ещё нет пароля — зарегистрируйтесь, чтобы закрепить это имя"},
            status=401)
    if not check_password(u, password):
        return web.json_response({"error": "Неверный пароль"}, status=401)

    token = uuid.uuid4().hex
    u["tokens"][token] = now()
    prune_tokens(u)
    mark_dirty()
    return web.json_response({"token": token, "me": public_user(u)})


async def api_admins_auth(request):
    """Вход в админ-панель по секретному ключу (/admins)."""
    try:
        data = await request.json()
    except Exception:
        data = {}
    key = str(data.get("key") or "")
    if not secrets.compare_digest(key.encode("utf-8"), ADMIN_KEY.encode("utf-8")):
        await asyncio.sleep(0.5)  # замедляем перебор
        return web.json_response({"error": "Неверный секретный ключ"}, status=403)
    token = uuid.uuid4().hex
    admin_sessions[token] = now()
    print("[kchat] вход в админ-панель")
    return web.json_response({"token": token, "ttl": ADMIN_SESSION_TTL})


def prune_tokens(u):
    if len(u["tokens"]) <= 10:
        return
    keep = sorted(u["tokens"].items(), key=lambda kv: -kv[1])[:10]
    u["tokens"] = dict(keep)


async def api_logout(request):
    try:
        data = await request.json()
    except Exception:
        data = {}
    token = str(data.get("token") or "")
    admin_sessions.pop(token, None)
    u = find_by_token(token)
    if u and u["id"] != "__admin__":
        u["tokens"].pop(token, None)
        mark_dirty()
    return web.json_response({"ok": True})


async def api_users(request):
    return web.json_response({"users": [public_user(x) for x in users.values()]})


async def api_stats(request):
    total = sum(len(a) for a in messages.values())
    return web.json_response({
        "ok": True, "app": "KChat", "version": 7,
        "users": sum(1 for x in users.values() if not x.get("is_bot")),
        "bots": sum(1 for x in users.values() if x.get("is_bot")),
        "premium": sum(1 for x in users.values() if x.get("premium")),
        "channels": len(channels),
        "online": sum(len(s) for s in sockets.values()),
        "messages": total, "chats": len(messages),
        "uptime_s": int(time.time() - STARTED),
    })


async def health_handler(request):
    online = sum(len(s) for s in sockets.values())
    return web.json_response({"ok": True, "app": "KChat", "version": 7,
                              "users": len(users), "online": online})


async def index_handler(request):
    resp = web.FileResponse(os.path.join(ROOT, "index.html"))
    resp.headers["Cache-Control"] = "no-cache"
    return resp


# ------------------------------------------------------------------ хранилище
def dump_state():
    os.makedirs(DATA_DIR, exist_ok=True)
    udata = []
    for u in users.values():
        udata.append({
            "id": u["id"], "name": u["name"], "color": u["color"],
            "password": u.get("password"), "tokens": u["tokens"],
            "last_seen": u["last_seen"], "created": u.get("created", 0),
            "premium": bool(u.get("premium")), "admin": bool(u.get("admin")),
            "banned": bool(u.get("banned")), "spamblock": bool(u.get("spamblock")),
            "is_bot": bool(u.get("is_bot")), "owner": u.get("owner"),
            "bot_reply": u.get("bot_reply", ""), "bio": u.get("bio", ""),
            "username": u.get("username", ""),
            "emoji": u.get("emoji", "") if u.get("is_bot") else "",
            "welcome": u.get("welcome", "") if u.get("is_bot") else "",
            "desc": u.get("desc", "") if u.get("is_bot") else "",
            "scenarios": u.get("scenarios", []) if u.get("is_bot") else [],
            "db": u.get("db", {}) if u.get("is_bot") else {},
        })
    tmp = USERS_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(udata, f, ensure_ascii=False)
    os.replace(tmp, USERS_FILE)

    tmp = HISTORY_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"messages": messages, "last_read": last_read},
                  f, ensure_ascii=False)
    os.replace(tmp, HISTORY_FILE)

    tmp = CHANNELS_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(list(channels.values()), f, ensure_ascii=False)
    os.replace(tmp, CHANNELS_FILE)


def load_state():
    global messages, last_read
    try:
        if os.path.exists(USERS_FILE):
            with open(USERS_FILE, encoding="utf-8") as f:
                for row in json.load(f):
                    tokens = row.get("tokens", [])
                    if isinstance(tokens, dict):
                        tokens = {k: int(v) for k, v in tokens.items()}
                    else:
                        tokens = {t: now() for t in tokens}
                    users[row["id"]] = {
                        "id": row["id"], "name": row["name"],
                        "color": row.get("color", COLORS[0]),
                        "password": row.get("password"),
                        "tokens": tokens,
                        "last_seen": int(row.get("last_seen", 0)),
                        "created": int(row.get("created", 0)),
                        "premium": bool(row.get("premium")),
                        "admin": bool(row.get("admin")),
                        "banned": bool(row.get("banned")),
                        "spamblock": bool(row.get("spamblock")),
                        "is_bot": bool(row.get("is_bot")),
                        "owner": row.get("owner"),
                        "bot_reply": row.get("bot_reply", ""),
                        "bio": row.get("bio", ""),
                        "username": str(row.get("username") or "").lower(),
                        "emoji": str(row.get("emoji") or "") if row.get("is_bot") else "",
                        "welcome": row.get("welcome", ""),
                        "desc": row.get("desc", ""),
                        "scenarios": row.get("scenarios", []) if row.get("is_bot") else [],
                        "db": row.get("db", {}) if row.get("is_bot") else {},
                    }
            if users and not any(x.get("admin") for x in users.values()):
                first = min(users.values(), key=lambda x: x.get("created", 0))
                first["admin"] = True
            print("[kchat] загружено пользователей: %d" % len(users))
    except Exception as e:
        print("[kchat] не удалось прочитать users.json:", e)
    try:
        if os.path.exists(CHANNELS_FILE):
            with open(CHANNELS_FILE, encoding="utf-8") as f:
                for c in json.load(f):
                    channels[c["id"]] = {
                        "id": c["id"], "title": c["title"], "desc": c.get("desc", ""),
                        "owner": c["owner"],
                        "subs": [s for s in c.get("subs", []) if s in users],
                        "created": int(c.get("created", 0)),
                    }
            print("[kchat] загружено каналов: %d" % len(channels))
    except Exception as e:
        print("[kchat] не удалось прочитать channels.json:", e)
    try:
        if os.path.exists(HISTORY_FILE):
            with open(HISTORY_FILE, encoding="utf-8") as f:
                h = json.load(f)
            messages = h.get("messages", {})
            last_read = h.get("last_read", {})
            for arr in messages.values():
                arr.sort(key=lambda m: m.get("ts", 0))
            n = sum(len(a) for a in messages.values())
            print("[kchat] загружено сообщений: %d" % n)
    except Exception as e:
        print("[kchat] не удалось прочитать history.json:", e)


async def autosaver():
    global _dirty
    while True:
        await asyncio.sleep(2)
        # чистим просроченные сессии ботов
        for key in [k for k, s in bot_sessions.items()
                    if now() - s["ts"] > SESSION_TTL]:
            bot_sessions.pop(key, None)
        if _dirty:
            _dirty = False
            try:
                dump_state()
            except Exception as e:
                print("[kchat] ошибка сохранения:", e)


async def on_startup(app):
    app["autosaver"] = asyncio.ensure_future(autosaver())


async def on_cleanup(app):
    t = app.get("autosaver")
    if t:
        t.cancel()
    try:
        dump_state()
        print("[kchat] состояние сохранено при остановке")
    except Exception as e:
        print("[kchat] не удалось сохранить состояние:", e)


def create_app():
    app = web.Application(client_max_size=4 * 1024 * 1024)
    app.router.add_get("/", index_handler)
    app.router.add_get("/admins", index_handler)
    app.router.add_get("/health", health_handler)
    app.router.add_get("/api/stats", api_stats)
    app.router.add_post("/api/register", api_register)
    app.router.add_post("/api/login", api_login)
    app.router.add_post("/api/admins/auth", api_admins_auth)
    app.router.add_post("/api/logout", api_logout)
    app.router.add_get("/api/users", api_users)
    app.router.add_get("/ws", ws_handler)
    app.on_startup.append(on_startup)
    app.on_cleanup.append(on_cleanup)
    return app


STARTED = time.time()

if __name__ == "__main__":
    load_state()
    print("[kchat] запускаю сервер на http://%s:%d" % (HOST, PORT))
    if ADMIN_KEY == "kchat-admin":
        print("[kchat] ВНИМАНИЕ: секретный ключ админ-панели стандартный —"
              " задайте переменную окружения KCHAT_ADMIN_KEY")
    web.run_app(create_app(), host=HOST, port=PORT)
