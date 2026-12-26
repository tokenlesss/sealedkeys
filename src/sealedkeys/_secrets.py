"""Finds the secrets a program holds, and knows which website each one belongs to."""

from __future__ import annotations

import base64
import html
import json
import os
import re
import sys
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote, quote_plus, unquote

# Service: words in a variable's name, what its keys look like, and the only websites that should ever get one.
# An empty tuple of websites means the secret itself is never sent anywhere (AWS keys sign requests instead).
MIXED = r"(?=[\w-]*[0-9])(?=[\w-]*[A-Z])(?=[\w-]*[a-z])"  # for short beginnings, which also occur in ordinary names
SERVICES: dict[str, tuple[tuple[str, ...], str, tuple[str, ...]]] = {
    "ANTHROPIC": (("ANTHROPIC", "CLAUDE"), r"sk-ant-[\w-]{20,}", ("api.anthropic.com",)),
    "OPENROUTER": (("OPENROUTER",), r"sk-or-v1-[0-9a-f]{32,}", ("openrouter.ai",)),
    "OPENAI": (("OPENAI",), r"sk-(?:proj|svcacct|admin)-[\w-]{20,}|sk-\w{20}T3BlbkFJ\w{20}", ("api.openai.com",)),
    "GEMINI": (("GEMINI",), "", ("*.googleapis.com",)),
    "GOOGLE": (("GOOGLE",), r"AIza[\w-]{35}|AQ\.Ab8R[\w-]{40,}|ya29\.[\w-]{40,}|1//0[\w-]{40,}|GOCSPX-[\w-]{28}", ("*.googleapis.com", "accounts.google.com")),
    "GROQ": (("GROQ",), r"gsk_[A-Za-z0-9]{40,}", ("api.groq.com",)),
    "MISTRAL": (("MISTRAL",), "", ("api.mistral.ai",)),
    "COHERE": (("COHERE",), "", ("api.cohere.com", "api.cohere.ai")),
    "XAI": (("XAI",), r"xai-[A-Za-z0-9]{40,}", ("api.x.ai",)),
    "DEEPSEEK": (("DEEPSEEK",), "", ("api.deepseek.com",)),
    "TOGETHER": (("TOGETHER", "TOGETHERAI"), r"tgp_v1_[\w-]{40,}", ("api.together.xyz", "api.together.ai")),
    "FIREWORKS": (("FIREWORKS",), r"fw_" + MIXED + r"[A-Za-z0-9]{22,}", ("api.fireworks.ai",)),
    "PERPLEXITY": (("PERPLEXITY",), r"pplx-[A-Za-z0-9]{40,}", ("api.perplexity.ai",)),
    "REPLICATE": (("REPLICATE",), r"r8_[A-Za-z0-9]{30,}", ("api.replicate.com",)),
    "HUGGINGFACE": (("HF", "HUGGINGFACE", "HUGGINGFACEHUB"), r"(?:hf|api_org)_[A-Za-z0-9]{34,37}(?!\w)", ("huggingface.co", "*.huggingface.co")),
    "ELEVENLABS": (("ELEVENLABS",), r"sk_[0-9a-f]{48}", ("*.elevenlabs.io",)),
    "GITHUB": (("GITHUB", "GH"), r"gh[pousr]_[A-Za-z0-9]{30,}|github_pat_\w{30,}", ("api.github.com", "github.com", "uploads.github.com")),
    "GITLAB": (("GITLAB",), r"gl(?:pat|dt|rt|ft|soat|agent|imt|ptt|oas|ffct)-[\w-]{20,}(?:\.\w{9})?|glcbt-\w{1,5}_[\w-]{20,}", ("gitlab.com",)),
    "STRIPE": (("STRIPE",), r"[sr]k_(?:org_)?(?:live|test|prod)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9+/=]{24,}", ("api.stripe.com", "files.stripe.com")),
    "SLACK": (("SLACK",), r"xox[abeoprs]-(?:\d-)?\d{8,}-[\w-]{10,}|xox[ar]-(?:\d-)?\w{20,}|xoxe(?:\.xox[bp])?-\d-\w{100,}|xapp-\d-[\w-]{20,}", ("slack.com", "www.slack.com")),
    "DISCORD": (("DISCORD",), r"[MNO][A-Za-z\d]{23,27}\.[\w-]{6}\.[\w-]{27,}", ("discord.com", "discordapp.com")),
    "TELEGRAM": (("TELEGRAM",), r"\d{8,10}:AA[\w-]{33}", ("api.telegram.org",)),
    "TWILIO": (("TWILIO",), r"SK[0-9a-f]{32}", ("*.twilio.com",)),
    "SENDGRID": (("SENDGRID",), r"SG\.[\w-]{16,}\.[\w-]{16,}", ("api.sendgrid.com",)),
    "RESEND": (("RESEND",), r"re_[A-Za-z0-9]{8}_[A-Za-z0-9]{20,}", ("api.resend.com",)),
    "NOTION": (("NOTION",), r"ntn_[A-Za-z0-9]{40,}|secret_[A-Za-z0-9]{43}", ("api.notion.com",)),
    "LINEAR": (("LINEAR",), r"lin_api_[A-Za-z0-9]{30,}", ("api.linear.app",)),
    "AIRTABLE": (("AIRTABLE",), r"pat[A-Za-z0-9]{14}\.[0-9a-f]{64}", ("api.airtable.com",)),
    "TAVILY": (("TAVILY",), r"tvly-[\w-]{20,}", ("api.tavily.com",)),
    "SERPAPI": (("SERPAPI",), "", ("serpapi.com",)),
    "SERPER": (("SERPER",), "", ("google.serper.dev",)),
    "EXA": (("EXA",), "", ("api.exa.ai",)),
    "BRAVE": (("BRAVE",), "", ("api.search.brave.com",)),
    "FIRECRAWL": (("FIRECRAWL",), r"fc-[0-9a-f]{32}", ("api.firecrawl.dev",)),
    "OPENWEATHER": (("OPENWEATHER", "OPENWEATHERMAP", "OWM"), "", ("*.openweathermap.org",)),
    "LANGSMITH": (("LANGSMITH", "LANGCHAIN"), r"lsv2_\w{30,}", ("*.smith.langchain.com",)),
    "PYPI": (("PYPI",), r"pypi-AgE[\w-]{50,}", ("upload.pypi.org",)),
    "NPM": (("NPM",), r"npm_[A-Za-z0-9]{36}", ("registry.npmjs.org",)),
    "AWS": (("AWS",), r"(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}|(?:IQoJb3JpZ2lu|F[wQ]oGZXIvYXdz|F[wQ]oDYXdz)[A-Za-z0-9+/]{100,}={0,2}", ()),
    "BEDROCK": (
        ("BEDROCK",),
        r"(?<![+/])ABSK[A-Za-z0-9+/]{100,280}={0,2}(?![+/=])|bedrock-api-key-[A-Za-z0-9+/=]{40,}",
        ("bedrock.*.amazonaws.com", "bedrock-runtime.*.amazonaws.com"),
    ),
    "CEREBRAS": (("CEREBRAS",), r"csk-[a-z0-9]{40,}", ("api.cerebras.ai",)),
    "NVIDIA": (("NVIDIA",), r"nvapi-[\w-]{40,}", ("*.api.nvidia.com", "api.ngc.nvidia.com")),
    "VOYAGE": (("VOYAGE", "VOYAGEAI"), r"pa-" + MIXED + r"[\w-]{40,}", ("api.voyageai.com",)),
    "JINA": (("JINA",), r"jina_[\w-]{40,}", ("*.jina.ai",)),
    "PINECONE": (("PINECONE",), r"pcsk_\w{40,}", ("*.pinecone.io",)),
    "LANGFUSE": (("LANGFUSE",), r"sk-lf-[0-9a-f-]{36}", ("cloud.langfuse.com", "*.cloud.langfuse.com")),
    "BROWSERBASE": (("BROWSERBASE",), r"bb_live_[\w-]{20,}", ("*.browserbase.com",)),
    "APIFY": (("APIFY",), r"apify_api_[A-Za-z0-9]{30,}", ("api.apify.com", "*.apify.actor")),
    "SHOPIFY": (("SHOPIFY",), r"shp(?:at|ca|pa|ss|tka)_[0-9a-fA-F]{32}", ("*.myshopify.com",)),
    "SQUARE": (("SQUARE",), r"(?:EAAA|sq0(?:atp|csp)-)[\w-]{22,60}(?![+/=])", ("connect.squareup.com", "connect.squareupsandbox.com")),
    "BREVO": (("BREVO", "SENDINBLUE"), r"xkeysib-[0-9a-f]{64}-[A-Za-z0-9]{16}", ("api.brevo.com",)),
    "MAILGUN": (("MAILGUN",), r"key-[0-9a-f]{32}", ("api.mailgun.net", "api.eu.mailgun.net")),
    "MAILCHIMP": (("MAILCHIMP",), r"[0-9a-f]{32}-us\d{1,2}", ("*.api.mailchimp.com",)),
    "FIGMA": (("FIGMA",), r"fig[dou]_[\w-]{36,}", ("api.figma.com", "www.figma.com")),
    "ATLASSIAN": (("ATLASSIAN", "JIRA", "CONFLUENCE"), r"ATATT3[\w=-]{50,}|ATCTT3[\w=-]{50,}", ("*.atlassian.net", "*.atlassian.com")),
    "BITBUCKET": (("BITBUCKET",), r"ATBB[A-Za-z0-9]{28,}", ("api.bitbucket.org", "bitbucket.org")),
    "ASANA": (("ASANA",), r"[12]/\d{16}/\d{16}:[0-9a-f]{32}", ("app.asana.com",)),
    "POSTMAN": (("POSTMAN",), r"PMAK-[0-9a-f]{24}-[0-9a-f]{34}", ("api.getpostman.com",)),
    "HUBSPOT": (("HUBSPOT",), r"pat-(?:na|eu|ap)\d-[0-9a-f-]{36}", ("api.hubapi.com",)),
    "VERCEL": (("VERCEL",), r"vc[a-z]_[A-Za-z0-9]{24,}", ("api.vercel.com",)),
    "SUPABASE": (("SUPABASE",), r"sbp_[0-9a-f]{40}|sb_secret_[\w-]{24,}", ("api.supabase.com", "*.supabase.co")),
    "NEON": (("NEON",), r"napi_[a-z0-9]{40,}", ("console.neon.tech",)),
    "PLANETSCALE": (("PLANETSCALE",), r"pscale_(?:tkn|pw|oauth)_[\w=.-]{32,}", ("api.planetscale.com",)),
    "RENDER": (("RENDER",), r"rnd_[A-Za-z0-9]{24,}", ("api.render.com",)),
    "NETLIFY": (("NETLIFY",), r"nf[pcu]_[A-Za-z0-9]{36}", ("api.netlify.com",)),
    "FLY": (("FLY",), r"fm[12][ar]?_[A-Za-z0-9+/]{100,}={0,3}|fo1_[\w-]{43}", ("api.fly.io", "api.machines.dev")),
    "HEROKU": (("HEROKU",), r"HRKU-[\w-]{36,}", ("*.heroku.com",)),
    "DIGITALOCEAN": (("DIGITALOCEAN",), r"do[opr]_v1_[0-9a-f]{64}", ("*.digitalocean.com", "inference.do-ai.run")),
    "CLOUDFLARE": (("CLOUDFLARE", "CF"), r"cf(?:ut|at|k)_[A-Za-z0-9]{40,}|v1\.0-[0-9a-f]{24}-[0-9a-f]{146}", ("*.cloudflare.com",)),
    "DOCKER": (("DOCKER", "DOCKERHUB"), r"dckr_(?:pat|oat)_[\w-]{27,}", ("*.docker.com", "*.docker.io")),
    "RUBYGEMS": (("RUBYGEMS",), r"rubygems_[0-9a-f]{48}", ("rubygems.org",)),
    "CIRCLECI": (("CIRCLECI",), r"CCIPAT_\w{40,}", ("circleci.com",)),
    "DATABRICKS": (("DATABRICKS",), r"dapi[0-9a-f]{32}(?:-\d)?", ("*.databricks.com", "*.azuredatabricks.net")),
    "DOPPLER": (("DOPPLER",), r"dp\.(?:pt|st|ct|sa|scim|audit)\.[\w.-]{40,}", ("api.doppler.com",)),
    "SENTRY": (("SENTRY",), r"sntrys_[\w+/=]{60,}|sntryu_[0-9a-f]{64}", ("sentry.io", "*.sentry.io")),
    "TAILSCALE": (("TAILSCALE",), r"tskey-\w+-[\w-]{20,}", ("api.tailscale.com",)),
    "CONTENTFUL": (("CONTENTFUL",), r"CFPAT-[\w-]{40,}", ("*.contentful.com",)),
    "FACEBOOK": (("FACEBOOK", "FB", "META", "INSTAGRAM", "WHATSAPP"), r"EAA[MC][A-Za-z0-9]{100,}|\d{15,16}\|[\w-]{27}", ("*.facebook.com", "graph.instagram.com")),
}
_SHAPES = [(kind, shape) for kind, (_, shape, _) in SERVICES.items() if shape]
_SHAPES += [  # recognised, but with no home that is the same for everyone
    ("AZURE", r"[\w~.]{3}\dQ~[\w~.-]{31,34}|[A-Za-z0-9]{52}JQQJ99[A-Za-z0-9]{26}"),
    ("ALIBABA", r"LTAI[A-Za-z0-9]{20}"),
    ("YANDEX", r"AQVN[\w-]{35,38}"),
    ("MAPBOX", r"sk\.eyJ[\w-]{20,}\.[\w-]{20,}"),
    ("COMPOSIO", r"ak_" + MIXED + r"[\w-]{20}"),
    ("E2B", r"e2b_[0-9a-f]{40}"),
    ("SHIPPO", r"shippo_(?:live|test)_[0-9a-f]{40}"),
    ("TERRAFORM", r"[A-Za-z0-9]{14}\.atlasv1\.[\w=-]{60,}"),
    ("PULUMI", r"pul-[0-9a-f]{40}"),
    ("VAULT", r"hv[sb]\.[\w-]{80,}"),
    ("GRAFANA", r"glsa_[A-Za-z0-9]{32}_[0-9a-fA-F]{8}|glc_[A-Za-z0-9+/=]{60,}"),
    ("NEWRELIC", r"NRAK-[A-Z0-9]{27}"),
    ("ONEPASSWORD", r"ops_eyJ[A-Za-z0-9+/=]{200,}|A3-[A-Z0-9]{6}(?:-[A-Z0-9]{5,11}){4,5}"),
    ("AGE", r"AGE-SECRET-KEY-1[A-Z0-9]{58}"),
    ("PREFECT", r"pn[ub]_[A-Za-z0-9]{36}"),
    ("OPENSHIFT", r"sha256~[\w-]{43}"),
    ("ARTIFACTORY", r"AKCp[A-Za-z0-9]{69}|cmVmd[A-Za-z0-9]{59}"),
    ("SOURCEGRAPH", r"sgp_(?:(?:[0-9a-fA-F]{16}|local)_)?[0-9a-fA-F]{40}"),
    ("BUILDKITE", r"bkua_[0-9a-f]{40}"),
    ("POSTHOG", r"phx_[A-Za-z0-9]{40,}"),
    ("LAUNCHDARKLY", r"(?:sdk|api)-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"),
    ("DYNATRACE", r"dt0[a-z]\d{2}\.[A-Z0-9]{24}\.[A-Z0-9]{64}"),
    ("WALLET", r"[xyz]prv[1-9A-HJ-NP-Za-km-z]{100,}"),
    ("SLACK_WEBHOOK", r"https?://hooks\.slack\.com/(?:services|workflows|triggers)/[\w+/-]{30,}"),
    ("DISCORD_WEBHOOK", r"https://(?:\w+\.)?discord(?:app)?\.com/api/webhooks/\d{17,20}/[\w-]{60,}"),
    ("TEAMS_WEBHOOK", r"https://[\w-]+\.webhook\.office\.com/webhookb2/[\w@/-]{80,}"),
    ("API_KEY", r"sk-[A-Za-z0-9]{32,}|ek_[0-9a-f]{32}"),
    ("JWT", r"eyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{20,}"),
]
# A key can come right after a letter that isn't part of it: the n of a new line in JSON (\n), the end of a color in a terminal
# (ESC[32m), or a character written as a number (\u0022, \x1b, %3D).
START = r"(?:(?<![\w\\-])|(?<=\\[nrtbf])|(?<=[\[;\d]m)|(?<=\[K)|(?<=\\x[0-9a-fA-F]{2})|(?<=\\u[0-9a-fA-F]{4})|(?<=%[0-9a-fA-F]{2}))"
# Most words are no key, and trying every shape on each of them is slow. So first look at how long the word is, and how it begins.
_LONG_WORD = r"(?=[\w.~-]{20}|https?://|\d//?\d|\d{15,16}\||\d{8,10}:|xox|ABSK|fm\d|glc_|ops_|sntrys_)"
SHAPES = re.compile(START + _LONG_WORD + "(?:" + "|".join(f"(?P<{kind}>{shape})" for kind, shape in _SHAPES) + ")(?![A-Za-z0-9])")
PEM = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----(?:(?!-----BEGIN ).){40,}?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----", re.DOTALL)
URL_LOGIN = re.compile(r"(?<=://)([^\s:/@\"'\\\[]*):([^\s/@\"'\\\[]+)(?=@)")

_SECRET_WORDS = {"KEY", "APIKEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "PASS", "PWD", "PASSPHRASE", "CREDENTIAL", "CREDENTIALS", "CREDS", "WEBHOOK", "PAT", "PW"}
_SECRET_WORDS |= {"PGPASSWORD", "SSHPASS", "BEARER", "MNEMONIC", "UNSEAL", "SECRETKEY", "ACCESSKEY", "ACCOUNTKEY", "ACCESSTOKEN", "AUTHTOKEN"}
_MAYBE_SECRET = {"AUTH", "COOKIE", "JWT", "SIGNING", "SALT", "SAS", "SEED", "PHRASE", "OTP", "TOTP"}  # only if the value looks random
_NOT_SECRET = {"PUBLIC", "PUBLISHABLE", "CACHE", "SORT", "FOREIGN", "PARTITION", "IDEMPOTENCY"}
_NOT_SECRET_ENDS = {"PATH", "FILE", "DIR", "NAME", "USER", "TYPE", "HOST", "PORT", "TTL", "EXPIRES", "EXPIRY", "LENGTH", "SIZE", "LIMIT"}
_NOT_SECRET_ENDS |= {"ENDPOINT", "REGION", "VERSION", "ALGORITHM", "COUNT", "ENABLED", "PREFIX", "SUFFIX", "DOMAIN", "ISSUER", "AUDIENCE"}
_NOT_SECRET_ENDS |= {"PROVIDER", "HEADER", "FORMAT"}
# Personal details, only looked for with start(personal=True)
_PERSONAL = re.compile(
    START + r"(?:(?P<EMAIL>(?<![.+%])(?!git@)(?:[ODod]'(?=[A-Za-z]))?[A-Za-z0-9][\w.+%-]{0,63}@(?!\dx\.)[^\W_][\w-]{0,62}(?:\.[\w-]{1,63})*\.[A-Za-z]{2,24})"
    r"|(?<!\d\.)(?P<CARD>[2-6]\d{3}(?:(?P<by>[ -])\d{4}(?P=by)\d{4}(?P=by)\d{4}|(?P<of>[ -])\d{6}(?P=of)\d{4,5}|\d{9,15}))(?!\.\d)"
    r"|(?P<PHONE>\+(?!\d{4}-\d\d-\d\d|\d+\.\d{5})\d{1,3}[ .-]?\(?\d(?:[ ().-]{0,2}\d){6,12}"
    r"|(?:1[ .-])?(?:\([2-9]\d\d\) ?[2-9]\d\d[ .-]\d{4}|[2-9]\d\d(?P<dot>[.-])[2-9]\d\d(?P=dot)\d{4})|\(0\d{1,4}\) ?\d{3,4}[ -]?\d{3,4})"
    r"|(?P<IBAN>(?:A[DELOTZ]|B[AEGHRY]|C[HRYZ]|D[EKO]|E[EGS]|F[IOR]|G[BEILRT]|H[RU]|I[ELQST]|JO|K[WZ]|L[BCITUVY]|M[CDEKRTU]|N[LO]|P[KLST]|QA|R[OS]|S[ACEIKMV]|T[LNR]|UA|V[AG]|XK)"
    r"\d\d(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?)"
    r"|(?P<SSN>(?!000|666|9)\d{3}-(?!00)\d\d-(?!0000)\d{4})"  # United States
    r"|(?P<NINO>(?!BG|GB|KN|NK|NT|TN|ZZ)[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z] ?\d\d ?\d\d ?\d\d ?[A-D])"  # United Kingdom
    r"|(?P<PAN>[A-Z]{3}[ABCFGHJLPT][A-Z]\d{4}[A-Z])|(?P<AADHAAR>[2-9]\d{3}(?P<gap>[ -])\d{4}(?P=gap)\d{4}))(?![\w-])"  # India
)
_PHONE_SAID = re.compile(
    r"\b(?:phone|tel|telephone|mobile|cell|whatsapp|call)(?:[ _]?(?:number|no\.?|me|us|him|her|them|on|at|is))*[\"']?\s?[:=]?\s?[\"']?(?!\d{4}-\d\d-\d\d)(\+?\(?\d(?:[ ().-]{0,2}\d){7,13})(?![\w-])",
    re.IGNORECASE,
)
_CARD = re.compile(r"4(?:\d{12}|\d{15}|\d{18})|(?:5[1-5]|2[2-7]|35|50|56|57|58|6\d)\d{14}|3[47]\d{13}|3[0689]\d{12}|6[025]\d{17}")  # how long each firm's numbers are
STREAMLIT = ".streamlit/secrets.toml"
RUN_SECRETS = Path("/run/secrets")
ENV_FILES = (".env", ".env.local", ".env.development", ".env.production", ".env.staging", ".env.test", ".envrc")


@dataclass(frozen=True)
class Secret:
    name: str
    value: str = field(repr=False)
    homes: tuple[str, ...] | None = None  # None: not known. (): never sent anywhere.
    private: bool = False  # added with hide(): matched as a whole word, in upper or lower case
    forms: tuple[str, ...] = field(default=(), repr=False)
    number: int = field(default=0, repr=False)  # in the order they were found
    parts: tuple[str, ...] = field(default=(), repr=False)  # how it begins and how it ends, to see it in a text that was cut off

    @property
    def mark(self) -> str:
        return f"[hidden:{self.name}]"


def weak(value: str) -> bool:
    """Too short or too ordinary to hide: replacing "postgres" everywhere would garble harmless text."""
    return len(value) < 6 or (len(value) < 16 and (value.isdigit() or (value.isalpha() and (value.islower() or value.isupper() or value.istitle()))))


def is_secret_name(name: str) -> bool:
    words = re.split(r"[^A-Z0-9]+", re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).upper())
    if len(words) == 1 and words[0] in ("PWD", "KEY", "PASS", "PAT"):
        return False
    if _NOT_SECRET & set(words) or words[-1] in _NOT_SECRET_ENDS:
        return False
    if words[-1] in ("ID", "URL", "URI") and "AWS" not in words and "WEBHOOK" not in words:
        return False
    return bool(_SECRET_WORDS & set(words))


def homes_for(name: str, value: str) -> tuple[str, ...] | None:
    match = SHAPES.fullmatch(value)
    if match and match.lastgroup in SERVICES:
        return SERVICES[match.lastgroup][2]
    words = set(re.split(r"[^A-Z0-9]+", name.upper()))
    if words & {"AZURE", "WEBHOOK"}:
        return None
    return next((homes for tags, _, homes in SERVICES.values() if words & set(tags)), None)


def forms(value: str) -> tuple[str, ...]:
    """The ways a value can be written inside a request, longest first."""
    # PHP writes / as \/ in JSON, and Go writes & < > as numbers. Python shows a value in a list its own way. Web pages have two ways to write quotes.
    layer = {value, value.replace("/", "\\/"), re.sub("[&<>]", lambda m: f"\\u{ord(m.group()):04x}", value), repr(value)[1:-1]}
    layer |= {html.escape(value, quote=False), html.escape(value), html.escape(value, quote=False).replace('"', "&#34;").replace("'", "&#39;")}
    layer |= {value.replace("'", "'\\''"), value.replace("'", "'\"'\"'"), re.sub(r"([^\w@%+=:,./-])", r"\\\1", value)}  # in a shell command
    out = set(layer)
    for _ in range(3):  # JSON, and JSON inside JSON (tool arguments and tool results are often that)
        layer = {json.dumps(v, ensure_ascii=a)[1:-1] for v in layer for a in (True, False)}
        out |= layer
    raw = value.encode("utf-8", "surrogateescape")
    out |= {quote(raw, safe=""), quote(raw), quote_plus(raw)}
    if len(raw) >= 8:
        out |= {raw.hex(), raw.hex().upper()}
        for skip in range(3):  # base64 looks different depending on what comes before the value
            part = raw[skip:]
            part = part[: len(part) // 3 * 3]
            for encode in (base64.b64encode, base64.urlsafe_b64encode):
                if len(part) >= 6:
                    out.add(encode(part).decode())
    return tuple(sorted(out, key=len, reverse=True))


def _verhoeff(digits: str) -> bool:
    """The check digit of an Aadhaar number."""
    check = 0
    for i, digit in enumerate(reversed(digits)):
        n = int(digit)
        for _ in range(i % 8):
            n = (1, 5, 7, 6, 2, 8, 3, 0, 9, 4)[n]
        if check < 5:
            check = (check + n) % 5 + (5 if n >= 5 else 0)
        else:
            check = (check - n) % 5 + (0 if n >= 5 else 5)
    return check == 0


def personal(text: str) -> Iterator[tuple[str, str]]:
    """Personal details in some text, as (kind, value). Numbers with a check digit only count if it is right."""
    for match in _PERSONAL.finditer(text):
        kind, value = next((k, v) for k, v in match.groupdict().items() if v and k.isupper())
        plain = re.sub(r"[ -]", "", value)
        if kind == "CARD":
            if not _CARD.fullmatch(plain):
                continue
            digits = [int(d) for d in reversed(plain)]
            if sum(d if i % 2 == 0 else sum(divmod(d * 2, 10)) for i, d in enumerate(digits)) % 10:
                continue
        if kind == "IBAN" and int("".join(str(int(c, 36)) for c in plain[4:] + plain[:4])) % 97 != 1:
            continue
        if kind == "AADHAAR" and not _verhoeff(plain):
            continue
        yield kind if kind in ("EMAIL", "CARD", "PHONE", "IBAN") else "ID_NUMBER", value
    for match in _PHONE_SAID.finditer(text):
        yield "PHONE", match.group(1)


def read_env_file(path: Path) -> Iterator[tuple[str, str]]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return
    for match in re.finditer(r"""^[ \t]*(?:export[ \t]+)?([\w.-]+)[ \t]*=[ \t]*(?:"((?:[^"\\]|\\.)*)"|'([^']*)'|([^\r\n]*))""", text, re.MULTILINE):
        name, double, single, bare = match.groups()
        if double is not None:
            value = double.replace("\\n", "\n").replace('\\"', '"')
        else:
            value = single if single is not None else re.split(r"\s+#", bare, maxsplit=1)[0].strip()
        yield name, value


def env_paths() -> list[Path]:
    folders = [Path.cwd()]
    main = getattr(sys.modules.get("__main__"), "__file__", None)
    if main:
        folders.append(Path(main).resolve().parent)
    return [folder / name for folder in dict.fromkeys(folders) for name in (*ENV_FILES, STREAMLIT)]


def in_files() -> Iterator[tuple[str, str]]:
    """Docker and Kubernetes put each secret into a file of its own, and DB_PASSWORD_FILE says where that is."""
    files = {name[:-5]: Path(value) for name, value in os.environ.items() if name.endswith("_FILE") and is_secret_name(name[:-5]) and value}
    try:
        files |= {re.sub(r"\W", "_", path.name).upper(): path for path in RUN_SECRETS.iterdir()}
    except OSError:
        pass
    for name, path in files.items():
        try:
            value = path.read_text(encoding="utf-8").strip() if path.is_file() and path.stat().st_size < 20_000 else ""
        except (OSError, ValueError):
            continue
        if value and ("\n" not in value or PEM.search(value)):
            yield name, value


def from_setting(name: str, value: str) -> tuple[str, str] | None:
    """The secret inside one environment variable or .env line, as (name, value). None when there isn't one."""
    value = value.strip()
    if not value or value.startswith("[hidden:"):
        return None
    login = URL_LOGIN.search(value)
    if "://" in value and login:
        password = unquote(login.group(2))
        return (f"{name}_PASSWORD", password) if not weak(password) else (name, value)
    if SHAPES.fullmatch(value) or PEM.search(value):
        return name, value
    maybe = name.upper().rsplit("_", 1)[-1] in _MAYBE_SECRET and len(value) >= 16 and re.search(r"\d", value) and re.search(r"[A-Za-z]", value)
    if not (is_secret_name(name) or maybe or "SEED_PHRASE" in name.upper()) or value.startswith(("/", "~", "$", "./")) or os.path.exists(value):
        return None
    if "://" in value and "WEBHOOK" not in name.upper():
        return None
    return name, value
