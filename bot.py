"""
Mediatel SMS Stats Telegram Bot
- Cloudflare Turnstile bypass via 2Captcha (headless Playwright for token injection)
- After login: pure HTTP for all features
- Lazy session management — only logs in when user issues /login
- Per-user configurable credentials

Interactive flows:
  /order         — Pick country → pick range → allocate 10 numbers
  /order_bulk    — Multi-range bulk allocation with count
  /allocate      — Pick client to allocate numbers to
  /bulk_reclaim_client — Pick client to bulk-reclaim from
  /bulk_reclaim_range  — Pick range to bulk-reclaim
  /create48h     — Pick app for 48h numbers
  /last10min     — Pick active range
  /past, /psms_summary, /psms_details, /psms_statements — date-range queries
"""
import asyncio
import io
import logging
import time
import os
import re
from typing import Optional
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from concurrent.futures import ThreadPoolExecutor

import requests
from bs4 import BeautifulSoup
from playwright.async_api import async_playwright
from telegram import Update, InlineKeyboardButton, InlineKeyboardMarkup, InputFile
from telegram.ext import (
    Application, CommandHandler, CallbackQueryHandler,
    ContextTypes, MessageHandler, filters
)

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

# ─── Config ───────────────────────────────────────────────────────────────────
TWOCAPTCHA_KEY = os.environ.get("TWOCAPTCHA_KEY", "298ec7036c532387ea9ea4f1cdf3d15e")
BASE_URL = "https://mediateluk.com/sms"
LOGIN_PAGE_URL = f"{BASE_URL}/index.php?opt=shw_all_v2"
LOGIN_POST_URL = f"{BASE_URL}/index.php?login=1"

# Default credentials (can be overridden per user)
DEFAULT_CREDS = {"user": "7944", "pass": "10-16-2025@Swi"}

USER_AGENT = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/147.0.0.0 Safari/537.36'

# Parallel request settings (maximum speed defaults)
PARALLEL_CONCURRENCY = int(os.environ.get("MEDIATEL_CONCURRENCY", "20"))  # parallel sessions for /sall, /order_bulk
PARALLEL_POOL = ThreadPoolExecutor(max_workers=max(PARALLEL_CONCURRENCY * 2, 40))
PARALLEL_DELAY = float(os.environ.get("MEDIATEL_REQ_DELAY", "0.0"))  # delay between batches (0 = no delay)

# HTTP/SOCKS proxy for all outbound traffic to mediateluk.com (Cloudflare-friendly residential/CF-friendly IP).
# Format: "http://user:pass@host:port" or "socks5://user:pass@host:port".
# Required when running on AWS/datacenter IPs that Cloudflare blocks.
MEDIATEL_PROXY = os.environ.get("MEDIATEL_PROXY", "").strip() or None


def _parse_proxy_for_playwright(proxy_url: Optional[str]) -> Optional[dict]:
    """Convert proxy URL to Playwright's proxy dict format."""
    if not proxy_url:
        return None
    from urllib.parse import urlparse
    p = urlparse(proxy_url)
    proxy_dict = {"server": f"{p.scheme}://{p.hostname}:{p.port}"}
    if p.username:
        proxy_dict["username"] = p.username
    if p.password:
        proxy_dict["password"] = p.password
    return proxy_dict


def _proxies_for_requests(proxy_url: Optional[str]) -> Optional[dict]:
    """Convert proxy URL to requests' proxies dict format."""
    if not proxy_url:
        return None
    return {"http": proxy_url, "https": proxy_url}

# ─── Session Manager ─────────────────────────────────────────────────────────

def _build_requests_session(cookies: dict, user_agent: str = USER_AGENT) -> requests.Session:
    """Create a requests.Session with the given cookies and a large connection pool."""
    s = requests.Session()
    s.headers['User-Agent'] = user_agent
    for name, value in cookies.items():
        s.cookies.set(name, value, domain='mediateluk.com')
    from requests.adapters import HTTPAdapter
    adapter = HTTPAdapter(pool_connections=20, pool_maxsize=40, max_retries=0)
    s.mount('https://', adapter)
    s.mount('http://', adapter)
    proxies = _proxies_for_requests(MEDIATEL_PROXY)
    if proxies:
        s.proxies.update(proxies)
        s.trust_env = False  # ignore HTTP_PROXY env to avoid double-proxy
    return s


def _http_login_one(cf_cookies: dict, username: str, password: str, user_agent: str = USER_AGENT) -> Optional[requests.Session]:
    """Perform a single HTTP-only login (no captcha, no browser).
    Requires cf_clearance + other CF cookies to already be set.
    Returns a logged-in requests.Session with its own PHPSESSID, or None on failure.
    """
    try:
        # Start with only CF cookies (no PHPSESSID — server will create one)
        s = requests.Session()
        s.headers['User-Agent'] = user_agent
        from requests.adapters import HTTPAdapter
        adapter = HTTPAdapter(pool_connections=20, pool_maxsize=40, max_retries=0)
        s.mount('https://', adapter)
        s.mount('http://', adapter)
        proxies = _proxies_for_requests(MEDIATEL_PROXY)
        if proxies:
            s.proxies.update(proxies)
            s.trust_env = False
        for k, v in cf_cookies.items():
            if k.lower() != 'phpsessid':
                s.cookies.set(k, v, domain='mediateluk.com')
        # GET login page (server assigns fresh PHPSESSID)
        s.get(f"{BASE_URL}/index.php?opt=shw_all_v2", timeout=30)
        # POST credentials to the form's action
        r = s.post(f"{BASE_URL}/index.php?login=1",
                   data={"user": username, "password": password},
                   timeout=30, allow_redirects=True)
        # Validate login
        if 'name="password"' in r.text or 'Please enter your login details' in r.text:
            return None
        if len(r.text) < 10000:  # logged-in panel is always 50k+ bytes
            return None
        return s
    except Exception as e:
        logger.error(f"_http_login_one error: {e}")
        return None


@dataclass
class UserSession:
    username: str = ""
    password: str = ""
    cookies: dict = field(default_factory=dict)
    user_agent: str = ""
    last_active: float = 0
    logged_in: bool = False
    _req_session: Optional[requests.Session] = None
    alt_sessions: list = field(default_factory=list)  # extra logged-in requests.Sessions (different PHPSESSIDs)

    def is_valid(self) -> bool:
        if not self.logged_in:
            return False
        if time.time() - self.last_active > 1800:
            self.logged_in = False
            return False
        return True

    def touch(self):
        self.last_active = time.time()

    def get_requests_session(self) -> requests.Session:
        # Cache the Session for connection pooling (HTTP keep-alive across requests)
        if self._req_session is None:
            self._req_session = _build_requests_session(self.cookies, self.user_agent or USER_AGENT)
        return self._req_session
    
    def all_sessions(self) -> list[requests.Session]:
        """Return all available logged-in sessions: primary + alts."""
        return [self.get_requests_session()] + self.alt_sessions
    
    async def ensure_alt_sessions(self, target: int, status_cb=None) -> int:
        """Spawn additional HTTP-only login sessions in parallel until we have `target` total.
        Each extra session has a different PHPSESSID but shares the cf_clearance cookie.
        Returns the actual number of total sessions (primary + alts).
        """
        current = 1 + len(self.alt_sessions)
        needed = target - current
        if needed <= 0:
            return current
        
        if status_cb:
            await status_cb(f"⚡ Spawning {needed} extra HTTP sessions (parallel)...")
        
        loop = asyncio.get_event_loop()
        cf_cookies = {k: v for k, v in self.cookies.items() if k.lower() != 'phpsessid'}
        
        tasks = [
            loop.run_in_executor(PARALLEL_POOL, _http_login_one,
                                 cf_cookies, self.username, self.password, self.user_agent or USER_AGENT)
            for _ in range(needed)
        ]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        added = 0
        for r in results:
            if isinstance(r, requests.Session):
                self.alt_sessions.append(r)
                added += 1
        
        if status_cb:
            await status_cb(f"⚡ {added}/{needed} extra sessions ready (total: {1 + len(self.alt_sessions)})")
        
        return 1 + len(self.alt_sessions)


# Store sessions per telegram user_id
sessions: dict[int, UserSession] = {}

def get_session(user_id: int) -> UserSession:
    if user_id not in sessions:
        sessions[user_id] = UserSession(
            username=DEFAULT_CREDS['user'],
            password=DEFAULT_CREDS['pass']
        )
    return sessions[user_id]


# ─── Cloudflare Turnstile + Login ─────────────────────────────────────────────

async def solve_via_2captcha(sitekey: str, page_url: str, action: str, cdata: str, pagedata: str) -> Optional[dict]:
    loop = asyncio.get_event_loop()
    
    def submit():
        return requests.post("https://api.2captcha.com/createTask", json={
            "clientKey": TWOCAPTCHA_KEY,
            "task": {
                "type": "TurnstileTaskProxyless",
                "websiteURL": page_url,
                "websiteKey": sitekey,
                "action": action,
                "data": cdata,
                "pagedata": pagedata,
            }
        }, timeout=30).json()
    
    resp = await loop.run_in_executor(None, submit)
    if resp.get("errorId", 1) != 0:
        logger.error(f"2Captcha createTask error: {resp}")
        return None
    
    task_id = resp["taskId"]
    logger.info(f"2Captcha task: {task_id}")
    
    def poll():
        return requests.post("https://api.2captcha.com/getTaskResult", json={
            "clientKey": TWOCAPTCHA_KEY,
            "taskId": task_id,
        }, timeout=30).json()
    
    for _ in range(36):
        await asyncio.sleep(5)
        result = await loop.run_in_executor(None, poll)
        if result.get("status") == "ready":
            return {
                "token": result["solution"]["token"],
                "user_agent": result["solution"].get("userAgent", ""),
            }
        elif result.get("status") != "processing":
            logger.error(f"2Captcha poll error: {result}")
            return None
    
    return None


async def cloudflare_bypass_and_login(username: str, password: str, status_cb=None) -> Optional[UserSession]:
    """Full headless Cloudflare bypass + login. Returns UserSession with cookies."""
    async def _status(msg):
        if status_cb:
            await status_cb(msg)
    
    async with async_playwright() as pw:
        launch_kwargs = dict(headless=True, args=[
            '--no-sandbox',
            '--disable-blink-features=AutomationControlled',
            '--disable-features=IsolateOrigins,site-per-process',
        ])
        pw_proxy = _parse_proxy_for_playwright(MEDIATEL_PROXY)
        if pw_proxy:
            launch_kwargs['proxy'] = pw_proxy
            logger.info(f"Playwright using proxy: {pw_proxy['server']}")
        browser = await pw.chromium.launch(**launch_kwargs)
        ctx = await browser.new_context(
            user_agent=USER_AGENT,
            viewport={'width': 1280, 'height': 720},
        )
        page = await ctx.new_page()
        
        await page.add_init_script("""
            window.__turnstileParams = null;
            window.__tsCallback = null;
            const i = setInterval(() => {
                if (window.turnstile) {
                    clearInterval(i);
                    const origRender = window.turnstile.render;
                    window.turnstile.render = (el, params) => {
                        window.__turnstileParams = {
                            sitekey: params.sitekey,
                            action: params.action || 'managed',
                            cData: params.cData || '',
                            chlPageData: params.chlPageData || ''
                        };
                        window.__tsCallback = params.callback;
                        return origRender(el, params);
                    };
                }
            }, 50);
        """)
        
        await _status("🌐 Loading mediateluk.com...")
        try:
            await page.goto(LOGIN_PAGE_URL, wait_until='domcontentloaded', timeout=30000)
        except Exception as e:
            logger.error(f"Page load error: {e}")
        
        await page.wait_for_timeout(8000)
        params = await page.evaluate("window.__turnstileParams")
        
        if params:
            await _status(f"🤖 Cloudflare challenge detected. Solving via 2Captcha...")
            logger.info(f"Turnstile params: sitekey={params['sitekey']}, action={params['action']}")
            
            solution = await solve_via_2captcha(
                params['sitekey'], LOGIN_PAGE_URL,
                params['action'], params['cData'], params['chlPageData']
            )
            
            if not solution:
                await _status("❌ Failed to solve Cloudflare challenge")
                await browser.close()
                return None
            
            await _status("🔓 Injecting solution to bypass Cloudflare...")
            
            await page.evaluate(f"""
                (async () => {{
                    if (window.__tsCallback) {{
                        window.__tsCallback('{solution["token"]}');
                    }}
                }})()
            """)
            
            try:
                await page.wait_for_url(re.compile(r'.*opt=shw_all_v2'), timeout=15000)
            except:
                pass
            await page.wait_for_timeout(5000)
        
        content = await page.content()
        if 'Just a moment' in content[:1000]:
            await _status("❌ Still blocked by Cloudflare")
            await browser.close()
            return None
        
        await _status(f"🔐 Logging in as `{username}`...")
        
        try:
            await page.fill('input[name="user"]', username)
            await page.fill('input[name="password"]', password)
            await page.click('button[type="submit"]')
        except Exception as e:
            logger.error(f"Login form fill error: {e}")
            await browser.close()
            return None
        
        await page.wait_for_timeout(5000)
        
        new_content = await page.content()
        if 'Please enter your login details' in new_content or 'name="password"' in new_content:
            await _status("❌ Login failed — wrong username/password?")
            await browser.close()
            return None
        
        cookies_list = await ctx.cookies("https://mediateluk.com")
        cookies = {c['name']: c['value'] for c in cookies_list}
        
        await browser.close()
        
        return UserSession(
            username=username,
            password=password,
            cookies=cookies,
            user_agent=USER_AGENT,
            logged_in=True,
            last_active=time.time(),
        )


# ─── HTTP helpers ─────────────────────────────────────────────────────────────

def fetch_page(us: UserSession, opt: str = "", post_data: dict = None) -> Optional[str]:
    """Fetch (GET or POST) a page. Returns HTML or None if expired."""
    if not us.is_valid():
        return None
    
    url = f"{BASE_URL}/index.php"
    if opt:
        url += f"?opt={opt}"
    
    try:
        s = us.get_requests_session()
        if post_data:
            r = s.post(url, data=post_data, timeout=30, allow_redirects=True)
        else:
            r = s.get(url, timeout=30)
        us.touch()
        
        if 'Please enter your login details' in r.text or 'Just a moment' in r.text[:1000]:
            us.logged_in = False
            return None
        
        return r.text
    except Exception as e:
        logger.error(f"Fetch error: {e}")
        return None


# ─── HTML parsing utilities ───────────────────────────────────────────────────

# Robust attribute parser — handles single quotes, double quotes, and no quotes
ATTR_RE = re.compile(r"""(\w+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.I)

def parse_attrs(s: str) -> dict:
    out = {}
    for m in ATTR_RE.finditer(s):
        k = m.group(1).lower()
        v = m.group(2) if m.group(2) is not None else (m.group(3) if m.group(3) is not None else m.group(4) or '')
        out[k] = v
    return out


def parse_select_options(html: str, select_name: str) -> list[tuple[str, str]]:
    """Extract (value, text) tuples for all <option> in the named <select>."""
    # Find the select tag
    select_re = re.compile(
        rf"""<select[^>]*name\s*=\s*['"]?{re.escape(select_name)}['"]?[^>]*>(.*?)</select>""",
        re.S | re.I,
    )
    m = select_re.search(html)
    if not m:
        return []
    body = m.group(1)
    options = []
    for opt_m in re.finditer(r'<option([^>]*)>([^<]*)</option>', body, re.I | re.S):
        attrs = parse_attrs(opt_m.group(1))
        value = attrs.get('value', '')
        text = opt_m.group(2).strip()
        options.append((value, text))
    return options


def parse_page_content(html: str, max_rows: int = 50) -> str:
    """Extract main content (tables → markdown, etc.) for Telegram display."""
    soup = BeautifulSoup(html, 'html.parser')
    
    for tag in soup.find_all(['script', 'style', 'link', 'meta', 'nav']):
        tag.decompose()
    
    sidebar = soup.find(class_='sidebar')
    if sidebar:
        sidebar.decompose()
    
    main = (soup.find('div', class_='main-panel') or
            soup.find('div', class_='content') or
            soup.find('div', {'role': 'main'}) or
            soup.body or soup)
    
    output = []
    tables = main.find_all('table')
    for table in tables:
        # Skip tables that are only nav/menu
        if table.find_parent(['nav', 'header']):
            continue
        rows = table.find_all('tr')
        if not rows:
            continue
        
        headers = [th.get_text(strip=True) for th in rows[0].find_all(['th', 'td'])]
        if headers and any(h for h in headers):
            output.append('| ' + ' | '.join(headers) + ' |')
            output.append('|' + '|'.join(['---'] * len(headers)) + '|')
        
        for row in rows[1:max_rows + 1]:
            cells = [td.get_text(strip=True) for td in row.find_all(['td', 'th'])]
            if cells and any(c for c in cells):
                output.append('| ' + ' | '.join(cells) + ' |')
        if len(rows) > max_rows + 1:
            output.append(f'... ({len(rows) - max_rows - 1} more rows)')
        output.append('')
    
    if not output:
        for tag in main.find_all(['h1', 'h2', 'h3', 'h4', 'h5', 'p', 'li']):
            text = tag.get_text(strip=True)
            if text and len(text) > 2 and text not in output:
                output.append(text)
                if len(output) > 60:
                    break
    
    result = '\n'.join(output)
    result = re.sub(r'\n{3,}', '\n\n', result)
    return result if result.strip() else "(No data on this page)"


def extract_phone_numbers(html: str) -> list[str]:
    """Extract all phone numbers (international format) from response HTML."""
    # Match +XXXX... in table cells
    nums = re.findall(r'>\s*(\+\d{10,15})\s*<', html)
    # Dedupe while preserving order
    seen = set()
    out = []
    for n in nums:
        if n not in seen:
            seen.add(n)
            out.append(n)
    return out


def extract_order_table_after(html: str, prior: set[str]) -> list[str]:
    """From the order_numbers response, find numbers NOT in prior set."""
    all_nums = extract_phone_numbers(html)
    return [n for n in all_nums if n not in prior]


def extract_remaining_count(html: str) -> Optional[int]:
    m = re.search(r'order (\d+) more numbers', html)
    return int(m.group(1)) if m else None


# ─── Telegram message helpers ─────────────────────────────────────────────────

async def send_long(target, content: str, title: str = ""):
    """Send a message, splitting into chunks if necessary."""
    MAX = 3800
    if title and len(content) + len(title) + 20 <= MAX:
        await target.reply_text(f"*{title}*\n\n```\n{content}\n```", parse_mode='Markdown')
        return
    if title:
        await target.reply_text(f"*{title}*", parse_mode='Markdown')
    for i in range(0, len(content), MAX):
        chunk = content[i:i+MAX]
        try:
            await target.reply_text(f"```\n{chunk}\n```", parse_mode='Markdown')
        except Exception:
            await target.reply_text(chunk)


def make_keyboard(items: list[tuple[str, str]], cols: int = 2) -> InlineKeyboardMarkup:
    """Build an inline keyboard with N columns. items=[(label, callback_data)]."""
    rows = []
    for i in range(0, len(items), cols):
        rows.append([InlineKeyboardButton(label, callback_data=cb) for label, cb in items[i:i+cols]])
    return InlineKeyboardMarkup(rows)


# ─── Core Telegram handlers ───────────────────────────────────────────────────

async def cmd_start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    text = (
        "🔌 *Mediatel SMS Stats Bot*\n\n"
        "*Setup:*\n"
        "/setcreds <user> <pass> — Set credentials\n"
        "/login — Solve Cloudflare + login (~40s, $0.0015)\n"
        "/status — Check session\n"
        "/logout — Clear session\n"
        "/menu — Interactive menu\n\n"
        "*Interactive features:*\n"
        "/order — Order numbers (pick country → range)\n"
        "/order_bulk — Bulk order (multi-range + count, returns .txt)\n"
        "/sall — Select ALL ranges, N per range (returns .txt)\n"
        "/allocate — Assign numbers to a client\n"
        "/bulk_reclaim_client — Reclaim per client\n"
        "/bulk_reclaim_range — Reclaim per range\n"
        "/create48h — Create 48h numbers (pick app)\n"
        "/last10min — Show recent traffic\n\n"
        "*Read-only views:*\n"
        "/home /today /today\\_summary /summaries\n"
        "/payouts /past /statements /clients\n"
        "/allocations /ratecard /test\\_numbers\n"
        "/access\\_a2p /psms\\_summary /psms\\_details\n"
        "/pfi\\_summary /pfi\\_details /psms\\_statements\n"
        "/contact\n\n"
        "_Login is lazy — only happens when you call /login._"
    )
    await update.message.reply_text(text, parse_mode='Markdown')


async def cmd_login(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user_id = update.effective_user.id
    us = get_session(user_id)
    
    if not us.username or not us.password:
        await update.message.reply_text("❌ No credentials. Use /setcreds <user> <pass>")
        return
    
    msg = await update.message.reply_text(
        f"🔄 Starting login for `{us.username}`...\n"
        "This takes ~40 seconds (Cloudflare + 2Captcha + login).",
        parse_mode='Markdown'
    )
    
    async def status_cb(text):
        try:
            await msg.edit_text(text, parse_mode='Markdown')
        except Exception:
            pass
    
    try:
        result = await cloudflare_bypass_and_login(us.username, us.password, status_cb=status_cb)
    except Exception as e:
        logger.exception("Login error")
        try:
            await msg.edit_text(f"❌ Login crashed: `{str(e)[:200]}`", parse_mode='Markdown')
        except Exception:
            pass
        return
    
    if result:
        sessions[user_id] = result
        await msg.edit_text(
            f"✅ Logged in!\n"
            f"User: `{result.username}`\n\n"
            f"Try /menu or /order",
            parse_mode='Markdown'
        )
    else:
        await msg.edit_text("❌ Login failed. Check credentials and try /login again.")


async def cmd_logout(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user_id = update.effective_user.id
    us = get_session(user_id)
    us.logged_in = False
    us.cookies = {}
    us._req_session = None
    us.alt_sessions.clear()
    context.user_data.clear()
    await update.message.reply_text("✅ Session cleared. Use /login to reconnect.")


async def cmd_setcreds(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user_id = update.effective_user.id
    
    if len(context.args) < 2:
        await update.message.reply_text("Usage: `/setcreds <username> <password>`", parse_mode='Markdown')
        return
    
    username = context.args[0]
    password = ' '.join(context.args[1:])
    
    us = get_session(user_id)
    us.username = username
    us.password = password
    us.logged_in = False
    us.cookies = {}
    us._req_session = None
    us.alt_sessions.clear()
    
    try:
        await update.message.delete()
    except Exception:
        pass
    
    await context.bot.send_message(
        chat_id=update.effective_chat.id,
        text=f"✅ Credentials set: `{username}`\nUse /login to connect.",
        parse_mode='Markdown'
    )


async def cmd_status(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user_id = update.effective_user.id
    us = get_session(user_id)
    
    if us.is_valid():
        elapsed = int(time.time() - us.last_active)
        remaining = max(0, 1800 - elapsed)
        await update.message.reply_text(
            f"✅ *Session active*\n"
            f"User: `{us.username}`\n"
            f"Idle: {elapsed}s (expires in {remaining}s)\n"
            f"Cookies: {len(us.cookies)}\n"
            f"Parallel sessions: {1 + len(us.alt_sessions)}",
            parse_mode='Markdown'
        )
    else:
        await update.message.reply_text(
            f"❌ *Not logged in*\n"
            f"User: `{us.username or '(not set)'}`\n"
            f"Use /login to connect.",
            parse_mode='Markdown'
        )


# ─── Read-only page handler ───────────────────────────────────────────────────

async def generic_page_handler(update_or_query, context, opt: str, title: str):
    """Generic GET-and-display handler."""
    if hasattr(update_or_query, 'callback_query') and update_or_query.callback_query:
        target = update_or_query.callback_query.message
        user_id = update_or_query.effective_user.id
    elif hasattr(update_or_query, 'message'):
        target = update_or_query.message
        user_id = update_or_query.effective_user.id
    else:
        target = update_or_query.message
        user_id = update_or_query.from_user.id
    
    us = get_session(user_id)
    if not us.is_valid():
        await target.reply_text("❌ Not logged in. Use /login first.")
        return
    
    await target.reply_text(f"📡 Fetching *{title}*...", parse_mode='Markdown')
    
    loop = asyncio.get_event_loop()
    html = await loop.run_in_executor(None, fetch_page, us, opt)
    
    if html is None:
        await target.reply_text("❌ Session expired. Use /login to reconnect.")
        return
    
    content = parse_page_content(html)
    await send_long(target, content, title)


# Read-only command mappings (pages with no required input)
PAGE_COMMANDS = {
    'home': ('', 'Home'),
    'today': ('shw_sts_today', 'Today So Far'),
    'today_summary': ('shw_sts_today_sum', 'Today Summary'),
    'summaries': ('shw_sum', 'Today Summaries'),
    'payouts': ('shw_sts_today_v2', 'Payouts'),
    'statements': ('shw_sta', 'Statements'),
    'allocations': ('shw_allo', 'Allocations'),
    'clients': ('shw_mge', 'Manage Clients'),
    'ratecard': ('shw_ratecardf', 'Rate Card'),
    'test_numbers': ('shw_test_np', 'SMS Test Numbers'),
    'access_a2p': ('shw_access_a2p', 'SMS Access (App/A2P)'),
    'pfi_summary': ('shw_pfi_new', 'PFI Summary'),
    'pfi_details': ('shw_pfi_det_new', 'PFI Details'),
    'contact': ('shw_contact', 'Contact'),
}


def make_page_handler(opt: str, title: str):
    async def handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
        await generic_page_handler(update, context, opt, title)
    return handler


# ─── Date-range commands (past, psms_*) ───────────────────────────────────────

async def date_range_handler(update: Update, context: ContextTypes.DEFAULT_TYPE,
                              opt: str, title: str, default_days: int = 1):
    """For pages that need a date range. Args: /cmd [from_date] [to_date]"""
    user_id = update.effective_user.id
    us = get_session(user_id)
    if not us.is_valid():
        await update.message.reply_text("❌ Not logged in. Use /login first.")
        return
    
    # Parse args
    args = context.args or []
    today = datetime.now()
    yesterday = today - timedelta(days=1)
    default_from = (today - timedelta(days=default_days)).strftime("%d-%m-%Y")
    default_to = yesterday.strftime("%d-%m-%Y")
    
    if len(args) >= 2:
        d1, d2 = args[0], args[1]
    elif len(args) == 1:
        d1 = args[0]
        d2 = default_to
    else:
        d1 = default_from
        d2 = default_to
    
    # Validate format (DD-MM-YYYY)
    for d in (d1, d2):
        if not re.match(r'^\d{2}-\d{2}-\d{4}$', d):
            await update.message.reply_text(
                "❌ Date format: DD-MM-YYYY\n"
                f"Example: /{update.message.text.split()[0][1:]} 01-05-2026 27-05-2026"
            )
            return
    
    await update.message.reply_text(
        f"📡 Fetching *{title}* {d1} → {d2}...",
        parse_mode='Markdown'
    )
    
    post_data = {"opt": opt, "d1": d1, "d2": d2,
                 "datepicker": d1, "datepicker2": d2, "subidd": "ALL"}
    
    loop = asyncio.get_event_loop()
    html = await loop.run_in_executor(
        None, lambda: fetch_page(us, opt, post_data=post_data)
    )
    
    if html is None:
        await update.message.reply_text("❌ Session expired. Use /login to reconnect.")
        return
    
    content = parse_page_content(html)
    await send_long(update.message, content, f"{title} ({d1} → {d2})")


async def cmd_past(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await date_range_handler(update, context, 'shw_sts_fin', 'Past Stats')

async def cmd_psms_summary(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await date_range_handler(update, context, 'shw_sts', 'PSMS Summary')

async def cmd_psms_details(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await date_range_handler(update, context, 'shw_sts_det', 'PSMS Details')

async def cmd_psms_statements(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await date_range_handler(update, context, 'shw_psta', 'PSMS Statements')


# ─── Interactive flow: ORDER NUMBERS (Single Range) ───────────────────────────

def cached_ranges_key(us: UserSession) -> str:
    """Cache key for ranges list per user."""
    return f"ranges_{us.username}"


RANGES_CACHE_FILE = "/home/ubuntu/wasm_re/ranges_cache.json"


def load_ranges_from_disk() -> list[tuple[str, str]]:
    """Load cached ranges from disk if available."""
    import json
    try:
        with open(RANGES_CACHE_FILE) as f:
            data = json.load(f)
        return [tuple(r) for r in data.get('ranges', [])]
    except Exception:
        return []


def save_ranges_to_disk(ranges: list[tuple[str, str]]):
    """Persist ranges to disk so they survive past the 100/day limit."""
    import json
    try:
        with open(RANGES_CACHE_FILE, 'w') as f:
            json.dump({
                'ranges': [list(r) for r in ranges],
                'saved_at': time.time(),
                'count': len(ranges),
            }, f)
        logger.info(f"Saved {len(ranges)} ranges to disk")
    except Exception as e:
        logger.error(f"save_ranges_to_disk error: {e}")


async def get_ranges(us: UserSession, context: ContextTypes.DEFAULT_TYPE,
                     force_refresh: bool = False) -> list[tuple[str, str]]:
    """Fetch ranges from self_allo. Falls back to disk cache when endpoint returns empty
    (i.e., after 100/day limit is hit). Saves to disk whenever a fresh list arrives.
    """
    cache_key = "_ranges_cache"
    now = time.time()
    
    # In-memory cache (10 min)
    if not force_refresh:
        cached = context.user_data.get(cache_key)
        if cached and now - cached['time'] < 600:
            return cached['ranges']
    
    # Fetch from site
    loop = asyncio.get_event_loop()
    html = await loop.run_in_executor(None, fetch_page, us, 'self_allo')
    
    fresh_ranges: list[tuple[str, str]] = []
    if html:
        all_opts = parse_select_options(html, 'range')
        fresh_ranges = [(v, t) for v, t in all_opts if v and len(v) > 2]
    
    if fresh_ranges:
        # Persist fresh list to disk for future use
        context.user_data[cache_key] = {'time': now, 'ranges': fresh_ranges}
        save_ranges_to_disk(fresh_ranges)
        return fresh_ranges
    
    # Endpoint returned empty — fall back to disk cache (bypass for 100/day limit)
    disk_ranges = load_ranges_from_disk()
    if disk_ranges:
        logger.info(f"Ranges endpoint empty (limit hit?) → using {len(disk_ranges)} from disk cache")
        context.user_data[cache_key] = {'time': now, 'ranges': disk_ranges}
        return disk_ranges
    
    return []


def group_ranges_by_country(ranges: list[tuple[str, str]]) -> dict[str, list[tuple[str, str]]]:
    """Group ranges by country. Returns {country: [(value, text), ...]}."""
    groups = {}
    for value, text in ranges:
        # text format: "COUNTRY - Range Name"
        if ' - ' in text:
            country = text.split(' - ', 1)[0].strip()
        else:
            country = text.strip()
        groups.setdefault(country, []).append((value, text))
    return groups


async def cmd_order(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Start single-range order flow."""
    user_id = update.effective_user.id
    us = get_session(user_id)
    if not us.is_valid():
        await update.message.reply_text("❌ Not logged in. Use /login first.")
        return
    
    msg = await update.message.reply_text("📡 Loading ranges...")
    ranges = await get_ranges(us, context)
    if not ranges:
        await msg.edit_text("❌ Could not fetch ranges. Session may be expired.")
        return
    
    # Group by country
    groups = group_ranges_by_country(ranges)
    countries = sorted(groups.keys())
    
    context.user_data['order_state'] = 'pick_country'
    context.user_data['order_countries'] = countries
    context.user_data['order_groups'] = groups
    context.user_data['order_country_page'] = 0
    
    await show_country_picker(msg, context, page=0)


async def show_country_picker(msg, context, page: int = 0):
    countries = context.user_data.get('order_countries', [])
    PER_PAGE = 24
    start = page * PER_PAGE
    end = start + PER_PAGE
    page_countries = countries[start:end]
    total_pages = (len(countries) + PER_PAGE - 1) // PER_PAGE
    
    items = [(c, f"ord_c:{i}") for i, c in enumerate(page_countries, start=start)]
    rows = []
    # 3 per row
    for i in range(0, len(items), 3):
        rows.append([InlineKeyboardButton(lbl, callback_data=cb) for lbl, cb in items[i:i+3]])
    
    # Pagination row
    nav = []
    if page > 0:
        nav.append(InlineKeyboardButton("◀️ Prev", callback_data=f"ord_cp:{page - 1}"))
    nav.append(InlineKeyboardButton(f"{page+1}/{total_pages}", callback_data="ord_noop"))
    if end < len(countries):
        nav.append(InlineKeyboardButton("Next ▶️", callback_data=f"ord_cp:{page + 1}"))
    if nav:
        rows.append(nav)
    rows.append([InlineKeyboardButton("❌ Cancel", callback_data="ord_cancel")])
    
    try:
        await msg.edit_text(
            f"🌍 *Pick a country* (page {page+1}/{total_pages})",
            reply_markup=InlineKeyboardMarkup(rows),
            parse_mode='Markdown'
        )
    except Exception:
        await msg.reply_text(
            f"🌍 *Pick a country* (page {page+1}/{total_pages})",
            reply_markup=InlineKeyboardMarkup(rows),
            parse_mode='Markdown'
        )


async def show_range_picker(msg, context, country: str, page: int = 0):
    groups = context.user_data.get('order_groups', {})
    rngs = groups.get(country, [])
    PER_PAGE = 16
    start = page * PER_PAGE
    end = start + PER_PAGE
    page_rngs = rngs[start:end]
    total_pages = (len(rngs) + PER_PAGE - 1) // PER_PAGE
    
    # Save current country selection
    context.user_data['order_country'] = country
    
    # Store ranges in user_data for index-based callbacks
    context.user_data['order_ranges_list'] = rngs
    
    items = []
    for i, (value, text) in enumerate(page_rngs, start=start):
        # Extract just the range part (after "COUNTRY - ")
        label = text.split(' - ', 1)[1] if ' - ' in text else text
        items.append((label[:30], f"ord_r:{i}"))
    
    rows = []
    for i in range(0, len(items), 2):
        rows.append([InlineKeyboardButton(lbl, callback_data=cb) for lbl, cb in items[i:i+2]])
    
    nav = []
    if page > 0:
        nav.append(InlineKeyboardButton("◀️ Prev", callback_data=f"ord_rp:{page - 1}"))
    nav.append(InlineKeyboardButton(f"{page+1}/{total_pages}", callback_data="ord_noop"))
    if end < len(rngs):
        nav.append(InlineKeyboardButton("Next ▶️", callback_data=f"ord_rp:{page + 1}"))
    if nav:
        rows.append(nav)
    rows.append([InlineKeyboardButton("🔙 Back", callback_data="ord_back"),
                 InlineKeyboardButton("❌ Cancel", callback_data="ord_cancel")])
    
    await msg.edit_text(
        f"📞 *{country}* — pick range ({len(rngs)} available)",
        reply_markup=InlineKeyboardMarkup(rows),
        parse_mode='Markdown'
    )


async def do_allocate(query, context, range_value: str):
    """Submit allocation POST and show results."""
    user_id = query.from_user.id
    us = get_session(user_id)
    if not us.is_valid():
        await query.message.reply_text("❌ Session expired. Use /login.")
        return
    
    await query.message.edit_text(
        f"📡 Allocating from `{range_value}`...",
        parse_mode='Markdown'
    )
    
    # First get current numbers (to diff after)
    loop = asyncio.get_event_loop()
    
    def do_post():
        s = us.get_requests_session()
        # GET first to know existing numbers
        r0 = s.get(f"{BASE_URL}/index.php?opt=self_allo", timeout=30)
        prior = set(extract_phone_numbers(r0.text))
        remaining_before = extract_remaining_count(r0.text)
        # POST allocation
        r1 = s.post(f"{BASE_URL}/index.php?opt=self_allo",
                    data={"range": range_value, "allocate": "1"},
                    timeout=30, allow_redirects=True)
        us.touch()
        new_nums = [n for n in extract_phone_numbers(r1.text) if n not in prior]
        remaining_after = extract_remaining_count(r1.text)
        return new_nums, remaining_before, remaining_after, r1.text
    
    try:
        new_nums, before, after, html = await loop.run_in_executor(None, do_post)
    except Exception as e:
        await query.message.edit_text(f"❌ Allocation error: `{str(e)[:200]}`",
                                       parse_mode='Markdown')
        return
    
    if not new_nums:
        # Check for error message
        soup = BeautifulSoup(html, 'html.parser')
        body_text = soup.get_text(separator=' ', strip=True)
        err_clue = ""
        for kw in ('cannot', 'limit', 'maximum', 'already', 'exceeded', 'monitoring purposes'):
            m = re.search(rf'[^.\n]{{0,200}}{kw}[^.\n]{{0,200}}', body_text, re.I)
            if m:
                err_clue = m.group(0).strip()[:300]
                break
        await query.message.edit_text(
            f"⚠️ No numbers allocated for `{range_value}`.\n"
            f"Remaining today: {after if after is not None else '?'}\n"
            f"_{err_clue}_" if err_clue else "",
            parse_mode='Markdown'
        )
        return
    
    lines = ['\n'.join(new_nums)]
    msg = (
        f"✅ *Allocated {len(new_nums)} numbers* from `{range_value.split(' ', 1)[1] if ' ' in range_value else range_value}`\n"
        f"Remaining today: *{after}* (was {before})\n\n"
        f"```\n{lines[0]}\n```"
    )
    await query.message.edit_text(msg, parse_mode='Markdown')


# ─── Interactive flow: ORDER BULK (multi-range + count) ───────────────────────

async def cmd_order_bulk(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Start bulk order flow: count first, then ranges."""
    user_id = update.effective_user.id
    us = get_session(user_id)
    if not us.is_valid():
        await update.message.reply_text("❌ Not logged in. Use /login first.")
        return
    
    # Reset state
    context.user_data['bulk_state'] = 'ask_count'
    context.user_data['bulk_selected'] = []  # List of (value, text)
    
    await update.message.reply_text(
        "📦 *Bulk Order*\n\n"
        "Step 1/3 — How many numbers do you want in total?\n"
        "Each request = 10 numbers. So 50 = 5 requests.\n\n"
        "Reply with a number (e.g., `30`, `100`, `500`).",
        parse_mode='Markdown'
    )


async def handle_bulk_count_input(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Handle the count input for bulk order."""
    text = update.message.text.strip()
    if not text.isdigit():
        await update.message.reply_text("❌ Please send a positive number.")
        return
    
    count = int(text)
    if count < 1 or count > 5000:
        await update.message.reply_text("❌ Count must be 1–5000.")
        return
    
    # Round up to nearest 10
    count = ((count + 9) // 10) * 10
    
    context.user_data['bulk_count'] = count
    context.user_data['bulk_state'] = 'pick_ranges'
    
    user_id = update.effective_user.id
    us = get_session(user_id)
    
    msg = await update.message.reply_text(
        f"📦 *Bulk Order* — Total: {count} numbers\n\n"
        "Step 2/3 — Loading ranges..."
    )
    ranges = await get_ranges(us, context)
    if not ranges:
        await msg.edit_text("❌ Could not fetch ranges. /login again maybe.")
        return
    
    groups = group_ranges_by_country(ranges)
    context.user_data['bulk_countries'] = sorted(groups.keys())
    context.user_data['bulk_groups'] = groups
    
    await show_bulk_country_picker(msg, context, page=0)


async def show_bulk_country_picker(msg, context, page: int = 0):
    countries = context.user_data['bulk_countries']
    PER_PAGE = 24
    start = page * PER_PAGE
    page_countries = countries[start:start + PER_PAGE]
    total_pages = (len(countries) + PER_PAGE - 1) // PER_PAGE
    
    selected = context.user_data.get('bulk_selected', [])
    selected_set = {v for v, t in selected}
    count = context.user_data.get('bulk_count', 0)
    
    items = []
    for i, c in enumerate(page_countries, start=start):
        # Count how many selected from this country
        country_ranges = context.user_data['bulk_groups'].get(c, [])
        sel_count = sum(1 for v, t in country_ranges if v in selected_set)
        label = f"{c} ({sel_count})" if sel_count > 0 else c
        items.append((label[:25], f"bord_c:{i}"))
    
    rows = []
    for i in range(0, len(items), 3):
        rows.append([InlineKeyboardButton(lbl, callback_data=cb) for lbl, cb in items[i:i+3]])
    
    nav = []
    if page > 0:
        nav.append(InlineKeyboardButton("◀️", callback_data=f"bord_cp:{page-1}"))
    nav.append(InlineKeyboardButton(f"{page+1}/{total_pages}", callback_data="bord_noop"))
    if start + PER_PAGE < len(countries):
        nav.append(InlineKeyboardButton("▶️", callback_data=f"bord_cp:{page+1}"))
    if nav:
        rows.append(nav)
    
    # Action row
    rows.append([
        InlineKeyboardButton(f"✅ Done ({len(selected)} ranges, {count} nums)",
                             callback_data="bord_done"),
        InlineKeyboardButton("❌ Cancel", callback_data="bord_cancel"),
    ])
    
    try:
        await msg.edit_text(
            f"📦 *Bulk Order* — Target: {count} numbers\n"
            f"Selected ranges: {len(selected)}\n\n"
            f"Pick countries → then ranges (multi-select):",
            reply_markup=InlineKeyboardMarkup(rows),
            parse_mode='Markdown'
        )
    except Exception:
        pass


async def show_bulk_range_picker(msg, context, country: str, page: int = 0):
    groups = context.user_data['bulk_groups']
    rngs = groups.get(country, [])
    PER_PAGE = 16
    start = page * PER_PAGE
    page_rngs = rngs[start:start + PER_PAGE]
    total_pages = (len(rngs) + PER_PAGE - 1) // PER_PAGE
    
    context.user_data['bulk_country'] = country
    context.user_data['bulk_ranges_list'] = rngs
    
    selected = context.user_data.get('bulk_selected', [])
    selected_set = {v for v, t in selected}
    
    items = []
    for i, (value, text) in enumerate(page_rngs, start=start):
        label = text.split(' - ', 1)[1] if ' - ' in text else text
        mark = "✅ " if value in selected_set else ""
        items.append((f"{mark}{label[:24]}", f"bord_r:{i}"))
    
    rows = []
    for i in range(0, len(items), 2):
        rows.append([InlineKeyboardButton(lbl, callback_data=cb) for lbl, cb in items[i:i+2]])
    
    nav = []
    if page > 0:
        nav.append(InlineKeyboardButton("◀️", callback_data=f"bord_rp:{page-1}"))
    nav.append(InlineKeyboardButton(f"{page+1}/{total_pages}", callback_data="bord_noop"))
    if start + PER_PAGE < len(rngs):
        nav.append(InlineKeyboardButton("▶️", callback_data=f"bord_rp:{page+1}"))
    if nav:
        rows.append(nav)
    
    rows.append([
        InlineKeyboardButton("🔙 Back", callback_data="bord_back"),
        InlineKeyboardButton(f"✅ Done ({len(selected)})", callback_data="bord_done"),
    ])
    
    count = context.user_data.get('bulk_count', 0)
    await msg.edit_text(
        f"📦 *{country}* — tap to toggle (selected: {len(selected)})\n"
        f"Target: {count} numbers",
        reply_markup=InlineKeyboardMarkup(rows),
        parse_mode='Markdown'
    )


async def execute_bulk_order(query, context):
    """Execute the bulk order: distribute count across selected ranges, return numbers."""
    user_id = query.from_user.id
    us = get_session(user_id)
    if not us.is_valid():
        await query.message.reply_text("❌ Session expired. /login again.")
        return
    
    selected = context.user_data.get('bulk_selected', [])
    count = context.user_data.get('bulk_count', 0)
    
    if not selected:
        await query.message.edit_text("❌ No ranges selected. Cancelled.")
        context.user_data.pop('bulk_state', None)
        return
    
    if count <= 0:
        await query.message.edit_text("❌ Invalid count.")
        return
    
    total_requests = count // 10
    # Distribute requests round-robin across selected ranges
    plan = []
    for i in range(total_requests):
        plan.append(selected[i % len(selected)])
    
    # Status message
    status = await query.message.edit_text(
        f"⚡ *Bulk Order — Multi-Session Mode*\n"
        f"Setting up {PARALLEL_CONCURRENCY} parallel sessions...",
        parse_mode='Markdown'
    )
    
    # Spawn extra HTTP-only sessions for true parallelism
    async def _status(s):
        try:
            await status.edit_text(s, parse_mode='Markdown')
        except Exception:
            pass
    
    # Limit sessions to what we need (no point spawning 15 for 3 requests)
    target_sessions = min(PARALLEL_CONCURRENCY, max(1, total_requests))
    n_sessions = await us.ensure_alt_sessions(target_sessions, status_cb=_status)
    all_sess = us.all_sessions()
    n_sessions = min(n_sessions, target_sessions)
    
    # Execute IN PARALLEL across N sessions
    loop = asyncio.get_event_loop()
    all_numbers: list[tuple[str, str]] = []
    errors: list[str] = []
    success_count = 0
    
    def do_one_request(s: requests.Session, range_value: str, range_text: str) -> tuple[list[str], str, Optional[int]]:
        try:
            r = s.post(f"{BASE_URL}/index.php?opt=self_allo",
                       data={"range": range_value, "allocate": "1"},
                       timeout=30, allow_redirects=True)
            us.touch()
            all_nums = extract_phone_numbers(r.text)
            return all_nums, range_text, extract_remaining_count(r.text)
        except Exception as e:
            logger.error(f"bulk do_one_request error for {range_text}: {e}")
            return [], range_text, None
    
    # Initial baseline (use first session)
    def get_initial(s):
        r = s.get(f"{BASE_URL}/index.php?opt=self_allo", timeout=30)
        return set(extract_phone_numbers(r.text)), extract_remaining_count(r.text)
    
    seen_numbers, remaining = await loop.run_in_executor(PARALLEL_POOL, get_initial, all_sess[0])
    initial_remaining = remaining
    
    await status.edit_text(
        f"🚀 *Bulk allocating* ({n_sessions} parallel sessions)\n"
        f"Target: {count} numbers in {total_requests} requests across {len(selected)} ranges...",
        parse_mode='Markdown'
    )
    
    last_status_update = time.time()
    completed = 0
    start_ts = time.time()
    
    # Process in batches of n_sessions
    BATCH_SIZE = n_sessions
    for batch_start in range(0, len(plan), BATCH_SIZE):
        batch = plan[batch_start:batch_start + BATCH_SIZE]
        tasks = [
            loop.run_in_executor(PARALLEL_POOL, do_one_request, all_sess[i % n_sessions], rv, rt)
            for i, (rv, rt) in enumerate(batch)
        ]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        for result in results:
            completed += 1
            if isinstance(result, Exception):
                errors.append(f"#{completed} → {str(result)[:60]}")
                continue
            nums_on_page, range_text, rem = result
            if rem is not None:
                remaining = rem
            new = [n for n in nums_on_page if n not in seen_numbers]
            if new:
                seen_numbers.update(new)
                for n in new:
                    all_numbers.append((n, range_text))
                success_count += 1
            else:
                errors.append(f"#{completed} {range_text} → 0 numbers")
        
        # Update status every 3s or last batch
        now = time.time()
        if now - last_status_update > 3 or completed >= len(plan):
            try:
                pct = int(100 * completed / len(plan))
                elapsed = int(now - start_ts)
                rate = completed / max(elapsed, 1)
                await status.edit_text(
                    f"🚀 *Bulk allocating* ({n_sessions} parallel sessions)\n"
                    f"Progress: {completed}/{len(plan)} ({pct}%)\n"
                    f"Got: *{len(all_numbers)}* numbers (target {count})\n"
                    f"Remaining today: *{remaining if remaining is not None else '?'}*\n"
                    f"Speed: {rate:.1f} req/s • Elapsed: {elapsed}s\n"
                    f"Failed: {len(errors)} requests",
                    parse_mode='Markdown'
                )
            except Exception:
                pass
            last_status_update = now
        
        if PARALLEL_DELAY > 0:
            await asyncio.sleep(PARALLEL_DELAY)
        
        # Stop early if user got enough numbers
        if len(all_numbers) >= count:
            break
    
    # Build final response
    summary = (
        f"✅ *Bulk Order Done*\n\n"
        f"Got: *{len(all_numbers)}* / {count} numbers\n"
        f"Successful requests: {success_count}/{len(plan)}\n"
        f"Remaining today: *{remaining if remaining is not None else '?'}* (was {initial_remaining})\n"
        f"Ranges used: {len(selected)}\n"
    )
    
    if errors:
        summary += f"\n⚠️ Errors ({len(errors)}):\n"
        for err in errors[:10]:
            summary += f"• {err}\n"
        if len(errors) > 10:
            summary += f"• ... and {len(errors) - 10} more\n"
    
    if all_numbers:
        # Build txt file
        txt = "# Mediatel Bulk Order — " + datetime.now().strftime("%Y-%m-%d %H:%M:%S") + "\n"
        txt += f"# Target: {count}, Got: {len(all_numbers)}, Ranges: {len(selected)}\n\n"
        # Group by range
        by_range = {}
        for num, rng in all_numbers:
            by_range.setdefault(rng, []).append(num)
        for rng, nums in by_range.items():
            txt += f"\n## {rng} ({len(nums)} numbers)\n"
            for n in nums:
                txt += n + "\n"
        # Also "all numbers" section for easy paste
        txt += "\n\n## ALL NUMBERS (flat list)\n"
        for n, _ in all_numbers:
            txt += n + "\n"
        
        f = io.BytesIO(txt.encode('utf-8'))
        f.name = f"order_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        await query.message.edit_text(summary, parse_mode='Markdown')
        await query.message.reply_document(document=InputFile(f, filename=f.name),
                                            caption=f"{len(all_numbers)} numbers")
    else:
        await query.message.edit_text(summary, parse_mode='Markdown')
    
    # Clear state
    context.user_data.pop('bulk_state', None)
    context.user_data.pop('bulk_selected', None)
    context.user_data.pop('bulk_count', None)


# ─── /sall — Select ALL ranges, count per-range ──────────────────────────────

async def cmd_sall(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Select-all flow: every range × N numbers."""
    user_id = update.effective_user.id
    us = get_session(user_id)
    if not us.is_valid():
        await update.message.reply_text("❌ Not logged in. Use /login first.")
        return
    
    msg = await update.message.reply_text("📡 Loading all ranges...")
    ranges = await get_ranges(us, context)
    if not ranges:
        await msg.edit_text("❌ Could not fetch ranges. /login again maybe.")
        return
    
    context.user_data['sall_state'] = 'ask_count'
    context.user_data['sall_ranges'] = ranges
    
    await msg.edit_text(
        f"📦 *Select All*\n\n"
        f"Total ranges available: *{len(ranges)}*\n\n"
        f"How many numbers PER RANGE?\n"
        f"_(Each request = 10 numbers. Count must be multiple of 10.)_\n\n"
        f"Examples:\n"
        f"• `10` → 1 req/range × {len(ranges)} = {len(ranges)} requests, ~{len(ranges)*10} numbers max\n"
        f"• `20` → 2 req/range × {len(ranges)} = {len(ranges)*2} requests, ~{len(ranges)*20} numbers max\n\n"
        f"Reply with a number (10-200).",
        parse_mode='Markdown'
    )


async def handle_sall_count_input(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """User replies with count per range; execute the sall flow."""
    text = update.message.text.strip()
    if not text.isdigit():
        await update.message.reply_text("❌ Send a number (e.g., 10, 20, 50).")
        return
    
    per_range = int(text)
    if per_range < 1 or per_range > 200:
        await update.message.reply_text("❌ Count must be 1–200.")
        return
    
    # Round up to nearest 10
    per_range = ((per_range + 9) // 10) * 10
    requests_per_range = per_range // 10
    
    ranges: list[tuple[str, str]] = context.user_data.get('sall_ranges', [])
    if not ranges:
        await update.message.reply_text("❌ Range list missing. Run /sall again.")
        return
    
    total_requests = len(ranges) * requests_per_range
    
    # Confirm
    confirm_kb = InlineKeyboardMarkup([
        [InlineKeyboardButton(f"✅ Yes ({total_requests} requests)", callback_data="sall_go"),
         InlineKeyboardButton("❌ Cancel", callback_data="sall_cancel")],
    ])
    
    context.user_data['sall_per_range'] = per_range
    context.user_data['sall_requests_per_range'] = requests_per_range
    context.user_data['sall_state'] = 'confirm'
    
    eta_min = (total_requests * 0.6) / 60  # ~0.6s per request
    await update.message.reply_text(
        f"📦 *Confirm Select All*\n\n"
        f"• Ranges: *{len(ranges)}*\n"
        f"• Per range: *{per_range}* numbers ({requests_per_range} req/range)\n"
        f"• Total requests: *{total_requests}*\n"
        f"• Max numbers: *{total_requests * 10}*\n"
        f"• ETA: ~{eta_min:.1f} min\n\n"
        f"⚠️ Server may return 0 numbers after the 100/day limit. "
        f"Bot will continue and collect whatever it can.\n\n"
        f"Continue?",
        reply_markup=confirm_kb,
        parse_mode='Markdown'
    )


async def execute_sall(query, context):
    """Execute the select-all bulk allocation with multi-session TRUE PARALLELISM."""
    user_id = query.from_user.id
    us = get_session(user_id)
    if not us.is_valid():
        await query.message.edit_text("❌ Session expired. /login again.")
        return
    
    ranges: list[tuple[str, str]] = context.user_data.get('sall_ranges', [])
    per_range = context.user_data.get('sall_per_range', 10)
    requests_per_range = context.user_data.get('sall_requests_per_range', 1)
    
    if not ranges:
        await query.message.edit_text("❌ No ranges. /sall fir se chalao.")
        return
    
    total_planned = len(ranges) * requests_per_range
    
    # Build plan: list of (range_value, range_text, req_index)
    plan = []
    for range_value, range_text in ranges:
        for req_i in range(requests_per_range):
            plan.append((range_value, range_text, req_i))
    
    loop = asyncio.get_event_loop()
    
    status = await query.message.edit_text(
        f"⚡ *Select All — Multi-Session Mode*\n"
        f"Setting up {PARALLEL_CONCURRENCY} parallel sessions...",
        parse_mode='Markdown'
    )
    
    # Spawn extra HTTP-only logins for true parallelism
    async def _status(s):
        try:
            await status.edit_text(s, parse_mode='Markdown')
        except Exception:
            pass
    
    n_sessions = await us.ensure_alt_sessions(PARALLEL_CONCURRENCY, status_cb=_status)
    all_sess = us.all_sessions()
    
    # Initial baseline (use first session)
    def get_initial(s: requests.Session):
        r = s.get(f"{BASE_URL}/index.php?opt=self_allo", timeout=30)
        return set(extract_phone_numbers(r.text)), extract_remaining_count(r.text)
    
    initial_prior, initial_remaining = await loop.run_in_executor(PARALLEL_POOL, get_initial, all_sess[0])
    remaining = initial_remaining
    
    # Worker function: do one POST with a SPECIFIC session
    def do_one(s: requests.Session, range_value: str, range_text: str) -> tuple[list[str], str, Optional[int]]:
        try:
            r = s.post(f"{BASE_URL}/index.php?opt=self_allo",
                       data={"range": range_value, "allocate": "1"},
                       timeout=30, allow_redirects=True)
            us.touch()
            all_nums_on_page = extract_phone_numbers(r.text)
            return all_nums_on_page, range_text, extract_remaining_count(r.text)
        except Exception as e:
            logger.error(f"do_one error for {range_text}: {e}")
            return [], range_text, None
    
    await status.edit_text(
        f"🚀 *Select All running* ({n_sessions} parallel sessions)\n"
        f"Total: {total_planned} requests across {len(ranges)} ranges...",
        parse_mode='Markdown'
    )
    
    all_numbers: list[tuple[str, str]] = []
    seen_numbers: set[str] = set(initial_prior)
    errors_count = 0
    completed = 0
    last_update = 0
    start_ts = time.time()
    
    # Process in batches; each batch has one request per session
    BATCH_SIZE = n_sessions
    for batch_start in range(0, len(plan), BATCH_SIZE):
        batch = plan[batch_start:batch_start + BATCH_SIZE]
        # Assign each request to a different session in parallel
        tasks = [
            loop.run_in_executor(PARALLEL_POOL, do_one, all_sess[i % n_sessions], rv, rt)
            for i, (rv, rt, _) in enumerate(batch)
        ]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        for result in results:
            completed += 1
            if isinstance(result, Exception):
                errors_count += 1
                continue
            nums_on_page, range_text, rem = result
            if rem is not None:
                remaining = rem
            new = [n for n in nums_on_page if n not in seen_numbers]
            if new:
                seen_numbers.update(new)
                for n in new:
                    all_numbers.append((n, range_text))
            else:
                errors_count += 1
        
        # Status update every ~3 seconds
        now = time.time()
        if now - last_update > 3 or completed >= total_planned:
            try:
                pct = int(100 * completed / total_planned) if total_planned else 0
                elapsed = int(now - start_ts)
                rate = completed / max(elapsed, 1)
                eta_s = int((total_planned - completed) / max(rate, 0.1))
                await status.edit_text(
                    f"🚀 *Select All running* ({n_sessions} parallel sessions)\n"
                    f"Progress: {completed}/{total_planned} ({pct}%)\n"
                    f"Got: *{len(all_numbers)}* unique numbers\n"
                    f"Remaining today: *{remaining if remaining is not None else '?'}*\n"
                    f"Speed: {rate:.1f} req/s • Elapsed: {elapsed}s • ETA: ~{eta_s}s\n"
                    f"Zero/Failed: {errors_count}",
                    parse_mode='Markdown'
                )
            except Exception:
                pass
            last_update = now
        
        if PARALLEL_DELAY > 0:
            await asyncio.sleep(PARALLEL_DELAY)
    
    # Build summary
    elapsed = int(time.time() - (last_update or time.time()))
    summary = (
        f"✅ *Select All Done* (parallel x{PARALLEL_CONCURRENCY})\n\n"
        f"Numbers collected: *{len(all_numbers)}*\n"
        f"Requests made: {completed}/{total_planned}\n"
        f"Remaining today: *{remaining if remaining is not None else '?'}* (was {initial_remaining})\n"
        f"Ranges processed: {len(set(r[1] for r in all_numbers))}/{len(ranges)}\n"
        f"Zero/Failed: {errors_count}\n"
    )
    
    if all_numbers:
        # Build .txt
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        txt = f"# Mediatel Select All — {ts}\n"
        txt += f"# Per range: {per_range}, Got: {len(all_numbers)}, Ranges: {len(ranges)}\n\n"
        by_range = {}
        for num, rng in all_numbers:
            by_range.setdefault(rng, []).append(num)
        for rng, nums in sorted(by_range.items()):
            txt += f"\n## {rng} ({len(nums)} numbers)\n"
            for n in nums:
                txt += n + "\n"
        txt += "\n\n## ALL NUMBERS (flat list)\n"
        for n, _ in all_numbers:
            txt += n + "\n"
        
        bio = io.BytesIO(txt.encode('utf-8'))
        bio.name = f"sall_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        await query.message.edit_text(summary, parse_mode='Markdown')
        await query.message.reply_document(
            document=InputFile(bio, filename=bio.name),
            caption=f"{len(all_numbers)} numbers from {len(set(r[1] for r in all_numbers))} ranges"
        )
    else:
        await query.message.edit_text(summary, parse_mode='Markdown')
    
    # Cleanup
    for k in ('sall_state', 'sall_ranges', 'sall_per_range', 'sall_requests_per_range'):
        context.user_data.pop(k, None)


# ─── Interactive flow: Generic select-and-submit (Allocate, Reclaim, Create48h) ───

# Configs for each select-based flow
SELECT_FLOWS = {
    'allocate': {
        'opt': 'shw_all_v2',
        'select_name': 'selidd',
        'title': 'Allocate to Client',
        'submit_field_key': 'selidd',
        'extra_fields': {'selected2': '1'},
        'state_key': 'allocate_state',
    },
    'bulk_reclaim_client': {
        'opt': 'rec_bulk_v2',
        'select_name': 'idd',
        'title': 'Bulk Reclaim Per Client',
        'submit_field_key': 'idd',
        'extra_fields': {},
        'state_key': 'reclaim_c_state',
    },
    'bulk_reclaim_range': {
        'opt': 'rec_bulk_rng',
        'select_name': 'range',
        'title': 'Bulk Reclaim Per Range',
        'submit_field_key': 'range',
        'extra_fields': {'reclaim': 'YES'},
        'state_key': 'reclaim_r_state',
    },
    'create48h': {
        'opt': 'create_48h',
        'select_name': 'app',
        'title': 'Create 48h Numbers',
        'submit_field_key': 'app',
        'extra_fields': {},
        'state_key': 'create48h_state',
    },
    'last10min': {
        'opt': 'cr_traffic',
        'select_name': 'range',
        'title': 'Last 10 Minutes Traffic',
        'submit_field_key': 'range',
        'extra_fields': {'show': 'YES'},
        'state_key': 'cr_traffic_state',
    },
}


async def start_select_flow(update: Update, context: ContextTypes.DEFAULT_TYPE, flow_name: str):
    """Generic flow start: fetch options, show picker."""
    cfg = SELECT_FLOWS[flow_name]
    user_id = update.effective_user.id
    us = get_session(user_id)
    if not us.is_valid():
        await update.message.reply_text("❌ Not logged in. Use /login first.")
        return
    
    msg = await update.message.reply_text(f"📡 Loading {cfg['title']}...")
    
    loop = asyncio.get_event_loop()
    html = await loop.run_in_executor(None, fetch_page, us, cfg['opt'])
    if not html:
        await msg.edit_text("❌ Session expired. /login again.")
        return
    
    options = parse_select_options(html, cfg['select_name'])
    options = [(v, t) for v, t in options if v and len(v) > 0]
    
    if not options:
        await msg.edit_text(f"⚠️ No options for {cfg['title']}.\n_(Could mean: nothing to display right now)_",
                             parse_mode='Markdown')
        return
    
    # Save state
    context.user_data[cfg['state_key']] = {
        'options': options,
        'page': 0,
    }
    
    await show_select_picker(msg, context, flow_name, page=0)


async def show_select_picker(msg, context, flow_name: str, page: int = 0):
    cfg = SELECT_FLOWS[flow_name]
    state = context.user_data.get(cfg['state_key'], {})
    options = state.get('options', [])
    PER_PAGE = 20
    start = page * PER_PAGE
    end = start + PER_PAGE
    page_opts = options[start:end]
    total_pages = (len(options) + PER_PAGE - 1) // PER_PAGE
    
    items = []
    for i, (value, text) in enumerate(page_opts, start=start):
        label = text[:30] if text else value[:30]
        items.append((label, f"sel_{flow_name}:{i}"))
    
    rows = []
    for i in range(0, len(items), 2):
        rows.append([InlineKeyboardButton(lbl, callback_data=cb) for lbl, cb in items[i:i+2]])
    
    nav = []
    if page > 0:
        nav.append(InlineKeyboardButton("◀️", callback_data=f"selp_{flow_name}:{page-1}"))
    nav.append(InlineKeyboardButton(f"{page+1}/{total_pages}", callback_data="sel_noop"))
    if end < len(options):
        nav.append(InlineKeyboardButton("▶️", callback_data=f"selp_{flow_name}:{page+1}"))
    if nav:
        rows.append(nav)
    rows.append([InlineKeyboardButton("❌ Cancel", callback_data=f"selc_{flow_name}")])
    
    try:
        await msg.edit_text(
            f"📋 *{cfg['title']}* — pick one ({len(options)} total)",
            reply_markup=InlineKeyboardMarkup(rows),
            parse_mode='Markdown'
        )
    except Exception:
        await msg.reply_text(
            f"📋 *{cfg['title']}* — pick one",
            reply_markup=InlineKeyboardMarkup(rows),
            parse_mode='Markdown'
        )


async def execute_select_flow(query, context, flow_name: str, selected_value: str, selected_text: str):
    cfg = SELECT_FLOWS[flow_name]
    user_id = query.from_user.id
    us = get_session(user_id)
    
    await query.message.edit_text(
        f"📡 Submitting *{cfg['title']}* → `{selected_text}`...",
        parse_mode='Markdown'
    )
    
    post_data = {**cfg['extra_fields'], cfg['submit_field_key']: selected_value}
    
    loop = asyncio.get_event_loop()
    html = await loop.run_in_executor(
        None, lambda: fetch_page(us, cfg['opt'], post_data=post_data)
    )
    
    if not html:
        await query.message.edit_text("❌ Session expired. /login again.")
        return
    
    content = parse_page_content(html)
    
    # Clean up state
    context.user_data.pop(cfg['state_key'], None)
    
    title = f"{cfg['title']} → {selected_text}"
    if len(content) + len(title) + 20 <= 3800:
        await query.message.edit_text(
            f"*{title}*\n\n```\n{content}\n```",
            parse_mode='Markdown'
        )
    else:
        await query.message.edit_text(f"*{title}*", parse_mode='Markdown')
        await send_long(query.message, content)


# Command wrappers for each flow
async def cmd_allocate(update, context):
    await start_select_flow(update, context, 'allocate')

async def cmd_bulk_reclaim_client(update, context):
    await start_select_flow(update, context, 'bulk_reclaim_client')

async def cmd_bulk_reclaim_range(update, context):
    await start_select_flow(update, context, 'bulk_reclaim_range')

async def cmd_create48h(update, context):
    await start_select_flow(update, context, 'create48h')

async def cmd_last10min(update, context):
    await start_select_flow(update, context, 'last10min')


# ─── Menu ─────────────────────────────────────────────────────────────────────

async def cmd_menu(update_or_msg, context: ContextTypes.DEFAULT_TYPE):
    """Interactive menu."""
    keyboard = [
        [InlineKeyboardButton("📦 Order", callback_data="mn:order"),
         InlineKeyboardButton("📦📦 Bulk Order", callback_data="mn:order_bulk")],
        [InlineKeyboardButton("🚀 Select ALL", callback_data="mn:sall"),
         InlineKeyboardButton("⏳ Create 48h", callback_data="mn:create48h")],
        [InlineKeyboardButton("➕ Allocate", callback_data="mn:allocate"),
         InlineKeyboardButton("📞 Last 10 min", callback_data="mn:last10min")],
        [InlineKeyboardButton("🔄 Reclaim Client", callback_data="mn:bulk_reclaim_client"),
         InlineKeyboardButton("🔄 Reclaim Range", callback_data="mn:bulk_reclaim_range")],
        [InlineKeyboardButton("👥 Clients", callback_data="page_clients")],
        [InlineKeyboardButton("📊 Today", callback_data="page_today"),
         InlineKeyboardButton("📈 Today Summary", callback_data="page_today_summary")],
        [InlineKeyboardButton("💰 Payouts", callback_data="page_payouts"),
         InlineKeyboardButton("📑 Summaries", callback_data="page_summaries")],
        [InlineKeyboardButton("📜 Past Stats", callback_data="page_past"),
         InlineKeyboardButton("📝 Statements", callback_data="page_statements")],
        [InlineKeyboardButton("📋 Allocations", callback_data="page_allocations"),
         InlineKeyboardButton("💳 Rate Card", callback_data="page_ratecard")],
        [InlineKeyboardButton("🔢 Test Numbers", callback_data="page_test_numbers"),
         InlineKeyboardButton("📱 A2P", callback_data="page_access_a2p")],
        [InlineKeyboardButton("📊 PSMS Sum", callback_data="page_psms_summary"),
         InlineKeyboardButton("📊 PSMS Det", callback_data="page_psms_details")],
        [InlineKeyboardButton("📊 PFI Sum", callback_data="page_pfi_summary"),
         InlineKeyboardButton("📊 PFI Det", callback_data="page_pfi_details")],
        [InlineKeyboardButton("📊 PSMS Stmt", callback_data="page_psms_statements"),
         InlineKeyboardButton("📞 Contact", callback_data="page_contact")],
        [InlineKeyboardButton("🏠 Home", callback_data="page_home"),
         InlineKeyboardButton("🔁 Refresh", callback_data="menu_refresh")],
    ]
    reply_markup = InlineKeyboardMarkup(keyboard)
    target = update_or_msg.message if hasattr(update_or_msg, 'message') and update_or_msg.message else update_or_msg
    await target.reply_text(
        "📋 *Mediatel Menu* — Tap to start:",
        reply_markup=reply_markup,
        parse_mode='Markdown'
    )


# ─── Callback Query Dispatcher ────────────────────────────────────────────────

async def button_callback(update: Update, context: ContextTypes.DEFAULT_TYPE):
    query = update.callback_query
    await query.answer()
    
    data = query.data
    user_id = update.effective_user.id
    
    # Menu re-render
    if data == "menu_refresh":
        await cmd_menu(query.message, context)
        return
    
    # Menu → starts a flow
    if data.startswith("mn:"):
        flow = data[3:]
        us = get_session(user_id)
        if not us.is_valid():
            await query.message.reply_text("❌ Not logged in. /login first.")
            return
        # Make a fake "update" object with message=query.message for the flow starters
        class _FakeUpdate:
            def __init__(self, msg, user):
                self.message = msg
                self.effective_user = user
                self.effective_chat = msg.chat
        fake = _FakeUpdate(query.message, query.from_user)
        if flow == 'order':
            await cmd_order(fake, context)
        elif flow == 'order_bulk':
            await cmd_order_bulk(fake, context)
        elif flow == 'sall':
            await cmd_sall(fake, context)
        elif flow == 'allocate':
            await start_select_flow(fake, context, 'allocate')
        elif flow == 'create48h':
            await start_select_flow(fake, context, 'create48h')
        elif flow == 'bulk_reclaim_client':
            await start_select_flow(fake, context, 'bulk_reclaim_client')
        elif flow == 'bulk_reclaim_range':
            await start_select_flow(fake, context, 'bulk_reclaim_range')
        elif flow == 'last10min':
            await start_select_flow(fake, context, 'last10min')
        return
    
    # Read-only page from menu
    if data.startswith("page_"):
        cmd_name = data[5:]
        if cmd_name in PAGE_COMMANDS:
            opt, title = PAGE_COMMANDS[cmd_name]
            # Build fake update
            class _F:
                def __init__(self, m, u):
                    self.message = m
                    self.effective_user = u
                    self.effective_chat = m.chat
            await generic_page_handler(_F(query.message, query.from_user), context, opt, title)
        elif cmd_name == 'past':
            class _F:
                def __init__(self, m, u):
                    self.message = m
                    self.effective_user = u
                    self.effective_chat = m.chat
            fake = _F(query.message, query.from_user)
            context.args = []
            await cmd_past(fake, context)
        elif cmd_name == 'psms_summary':
            class _F:
                def __init__(self, m, u):
                    self.message = m
                    self.effective_user = u
                    self.effective_chat = m.chat
            fake = _F(query.message, query.from_user)
            context.args = []
            await cmd_psms_summary(fake, context)
        elif cmd_name == 'psms_details':
            class _F:
                def __init__(self, m, u):
                    self.message = m
                    self.effective_user = u
                    self.effective_chat = m.chat
            fake = _F(query.message, query.from_user)
            context.args = []
            await cmd_psms_details(fake, context)
        elif cmd_name == 'psms_statements':
            class _F:
                def __init__(self, m, u):
                    self.message = m
                    self.effective_user = u
                    self.effective_chat = m.chat
            fake = _F(query.message, query.from_user)
            context.args = []
            await cmd_psms_statements(fake, context)
        return
    
    # ── Order single flow ─────────────────────
    if data == "ord_noop":
        return
    if data == "ord_cancel":
        context.user_data.pop('order_state', None)
        context.user_data.pop('order_country', None)
        context.user_data.pop('order_ranges_list', None)
        await query.message.edit_text("❌ Order cancelled.")
        return
    if data == "ord_back":
        await show_country_picker(query.message, context,
                                   page=context.user_data.get('order_country_page', 0))
        return
    if data.startswith("ord_cp:"):
        page = int(data.split(":")[1])
        context.user_data['order_country_page'] = page
        await show_country_picker(query.message, context, page=page)
        return
    if data.startswith("ord_c:"):
        idx = int(data.split(":")[1])
        countries = context.user_data.get('order_countries', [])
        if 0 <= idx < len(countries):
            await show_range_picker(query.message, context, countries[idx], page=0)
        return
    if data.startswith("ord_rp:"):
        page = int(data.split(":")[1])
        country = context.user_data.get('order_country', '')
        await show_range_picker(query.message, context, country, page=page)
        return
    if data.startswith("ord_r:"):
        idx = int(data.split(":")[1])
        rngs = context.user_data.get('order_ranges_list', [])
        if 0 <= idx < len(rngs):
            value, text = rngs[idx]
            await do_allocate(query, context, value)
        return
    
    # ── Bulk order flow ──────────────────────
    if data == "bord_noop":
        return
    if data == "bord_cancel":
        context.user_data.pop('bulk_state', None)
        context.user_data.pop('bulk_selected', None)
        context.user_data.pop('bulk_count', None)
        await query.message.edit_text("❌ Bulk order cancelled.")
        return
    if data == "bord_back":
        await show_bulk_country_picker(query.message, context, page=0)
        return
    if data == "bord_done":
        await execute_bulk_order(query, context)
        return
    if data.startswith("bord_cp:"):
        page = int(data.split(":")[1])
        await show_bulk_country_picker(query.message, context, page=page)
        return
    if data.startswith("bord_c:"):
        idx = int(data.split(":")[1])
        countries = context.user_data.get('bulk_countries', [])
        if 0 <= idx < len(countries):
            await show_bulk_range_picker(query.message, context, countries[idx], page=0)
        return
    if data.startswith("bord_rp:"):
        page = int(data.split(":")[1])
        country = context.user_data.get('bulk_country', '')
        await show_bulk_range_picker(query.message, context, country, page=page)
        return
    if data.startswith("bord_r:"):
        idx = int(data.split(":")[1])
        rngs = context.user_data.get('bulk_ranges_list', [])
        if 0 <= idx < len(rngs):
            value, text = rngs[idx]
            # Toggle selection
            selected = context.user_data.setdefault('bulk_selected', [])
            existing = [(v, t) for v, t in selected if v == value]
            if existing:
                selected.remove(existing[0])
            else:
                selected.append((value, text))
            # Re-render
            country = context.user_data.get('bulk_country', '')
            # Figure out which page we were on
            page = idx // 16
            await show_bulk_range_picker(query.message, context, country, page=page)
        return
    
    # ── Generic select flow ──────────────────
    for flow in SELECT_FLOWS:
        if data == f"selc_{flow}":
            cfg = SELECT_FLOWS[flow]
            context.user_data.pop(cfg['state_key'], None)
            await query.message.edit_text(f"❌ {cfg['title']} cancelled.")
            return
        if data.startswith(f"selp_{flow}:"):
            page = int(data.split(":")[1])
            await show_select_picker(query.message, context, flow, page=page)
            return
        if data.startswith(f"sel_{flow}:"):
            idx = int(data.split(":")[1])
            cfg = SELECT_FLOWS[flow]
            state = context.user_data.get(cfg['state_key'], {})
            options = state.get('options', [])
            if 0 <= idx < len(options):
                value, text = options[idx]
                await execute_select_flow(query, context, flow, value, text)
            return
    if data == "sel_noop":
        return
    
    # ── /sall flow ───────────────────────────
    if data == "sall_cancel":
        for k in ('sall_state', 'sall_ranges', 'sall_per_range', 'sall_requests_per_range'):
            context.user_data.pop(k, None)
        await query.message.edit_text("❌ Select All cancelled.")
        return
    if data == "sall_go":
        await execute_sall(query, context)
        return


# ─── Text message handler (for bulk count input) ─────────────────────────────

async def text_input_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    state = context.user_data.get('bulk_state')
    if state == 'ask_count':
        await handle_bulk_count_input(update, context)
        return
    
    sall_state = context.user_data.get('sall_state')
    if sall_state == 'ask_count':
        await handle_sall_count_input(update, context)
        return


# ─── Main ─────────────────────────────────────────────────────────────────────

def main():
    # Default token hardcoded so VPS deploy needs no env setup.
    # Override anytime via TELEGRAM_BOT_TOKEN env var.
    BOT_TOKEN = os.environ.get(
        "TELEGRAM_BOT_TOKEN",
        "8859446409:AAHgHyt857OeCLDT1raLS08J_KPyKxG62iY",
    )
    if not BOT_TOKEN:
        print("ERROR: Set TELEGRAM_BOT_TOKEN environment variable")
        return
    
    app = Application.builder().token(BOT_TOKEN).build()
    
    # Core commands
    app.add_handler(CommandHandler("start", cmd_start))
    app.add_handler(CommandHandler("help", cmd_start))
    app.add_handler(CommandHandler("login", cmd_login))
    app.add_handler(CommandHandler("logout", cmd_logout))
    app.add_handler(CommandHandler("setcreds", cmd_setcreds))
    app.add_handler(CommandHandler("status", cmd_status))
    app.add_handler(CommandHandler("menu", cmd_menu))
    
    # Interactive flow commands
    app.add_handler(CommandHandler("order", cmd_order))
    app.add_handler(CommandHandler("order_bulk", cmd_order_bulk))
    app.add_handler(CommandHandler("sall", cmd_sall))
    app.add_handler(CommandHandler("allocate", cmd_allocate))
    app.add_handler(CommandHandler("bulk_reclaim_client", cmd_bulk_reclaim_client))
    app.add_handler(CommandHandler("bulk_reclaim_range", cmd_bulk_reclaim_range))
    app.add_handler(CommandHandler("create48h", cmd_create48h))
    app.add_handler(CommandHandler("last10min", cmd_last10min))
    
    # Date-range commands
    app.add_handler(CommandHandler("past", cmd_past))
    app.add_handler(CommandHandler("psms_summary", cmd_psms_summary))
    app.add_handler(CommandHandler("psms_details", cmd_psms_details))
    app.add_handler(CommandHandler("psms_statements", cmd_psms_statements))
    
    # Simple page commands
    for cmd_name, (opt, title) in PAGE_COMMANDS.items():
        app.add_handler(CommandHandler(cmd_name, make_page_handler(opt, title)))
    
    # Callback handler for buttons
    app.add_handler(CallbackQueryHandler(button_callback))
    
    # Text message handler (for bulk count input)
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, text_input_handler))
    
    total_cmds = len(PAGE_COMMANDS) + 7 + 7 + 4  # simple + core + flows + date-range
    print("=" * 50)
    print("Mediatel SMS Bot starting...")
    print(f"  2Captcha: {TWOCAPTCHA_KEY[:8]}...")
    print(f"  Default user: {DEFAULT_CREDS['user']}")
    print(f"  Total commands: ~{total_cmds}")
    print("=" * 50)
    app.run_polling(allowed_updates=Update.ALL_TYPES)


if __name__ == '__main__':
    main()
