"""What counts as a secret in some text, and what doesn't. Every key here is made up as the test runs."""

import base64
import json
import os
import random
import re
import string
import time
from urllib.parse import quote

import pytest

import sealedkeys
from sealedkeys import _find, _guard, _secrets

R = random.Random(7)
AN = string.ascii_letters + string.digits
HX = "0123456789abcdef"
LN = string.ascii_lowercase + string.digits
UN = string.ascii_uppercase + string.digits
U = AN + "-_"
AI = "https://api.openai.com/v1/chat/completions"


def r(n, a=AN):
    return "".join(R.choice(a) for _ in range(n))


def uuid():
    return "-".join(r(n, HX) for n in (8, 4, 4, 4, 12))


def b(n):
    return base64.b64encode(R.randbytes(n)).decode()


def h(n):
    return r(n, HX)


def guard(personal=False):
    new = _guard.Guard(quiet=True)
    new.personal = personal
    return new


def content(text, one=None):
    """A tool's result, as the model gets it."""
    body = json.dumps({"model": "m", "messages": [{"role": "tool", "content": text}]}).encode()
    change = (one or guard()).outgoing(AI, [], body)
    return json.loads(change.body)["messages"][0]["content"] if change else text


# The published format of each service's keys, with random characters
KEYS = {
    "anthropic": "sk-ant-api03-" + r(93, U) + "AA",
    "anthropic admin": "sk-ant-admin01-" + r(93, U) + "AA",
    "anthropic oauth": "sk-ant-oat01-" + r(93, U) + "AA",
    "openai project": "sk-proj-" + r(74, U) + "T3BlbkFJ" + r(74, U),
    "openai old": "sk-" + r(20) + "T3BlbkFJ" + r(20),
    "openrouter": "sk-or-v1-" + r(64, HX),
    "google api": "AIza" + r(35, U),
    "google auth key": "AQ.Ab8RN6" + r(44, U),
    "google oauth secret": "GOCSPX-" + r(28, U),
    "google access": "ya29." + "a0" + r(150, U),
    "google refresh": "1//0" + r(60, U),
    "huggingface org": "api_org_" + r(34, string.ascii_letters),
    "facebook app": r(16, "123456789") + "|" + r(27, U),
    "groq": "gsk_" + r(52),
    "xai": "xai-" + r(80),
    "perplexity": "pplx-" + r(48),
    "replicate": "r8_" + r(37),
    "huggingface": "hf_" + r(34),
    "elevenlabs": "sk_" + r(48, HX),
    "cerebras": "csk-" + r(48, LN),
    "nvidia": "nvapi-" + r(64, U),
    "fireworks": "fw_" + r(22),
    "together": "tgp_v1_" + r(43, U),
    "voyage": "pa-" + r(43, U),
    "jina": "jina_" + r(60, U),
    "pinecone": "pcsk_" + r(6) + "_" + r(63),
    "langfuse": "sk-lf-" + uuid(),
    "langsmith": "lsv2_pt_" + r(32, HX) + "_" + r(10, HX),
    "e2b": "e2b_" + r(40, HX),
    "browserbase": "bb_live_" + r(27, U),
    "firecrawl": "fc-" + r(32, HX),
    "tavily": "tvly-dev-" + r(32),
    "apify": "apify_api_" + r(36),
    "composio": "ak_" + r(20, U),
    "deepseek": "sk-" + r(32, HX),
    "openai ephemeral": "ek_" + r(32, HX),
    "github classic": "ghp_" + r(36),
    "github fine": "github_pat_" + r(22) + "_" + r(59),
    "github app": "ghs_" + r(36),
    "gitlab pat": "glpat-" + r(20, U),
    "gitlab deploy": "gldt-" + r(20, U),
    "gitlab runner": "glrt-" + r(20, U),
    "gitlab trigger": "glptt-" + r(40, HX),
    "gitlab job": "glcbt-64_" + r(20, U),
    "stripe": "sk_live_" + r(24),
    "stripe restricted": "rk_live_" + r(24),
    "stripe webhook": "whsec_" + r(32),
    "square": "EAAA" + r(60, U),
    "square 2": "sq0atp-" + r(22, U),
    "shopify": "shpat_" + r(32, HX),
    "shopify secret": "shpss_" + r(32, HX),
    "shippo": "shippo_live_" + r(40, HX),
    "slack bot": "xoxb-" + r(12, "123456789") + "-" + r(12, "123456789") + "-" + r(24),
    "slack app": "xapp-1-" + r(11, UN) + "-" + r(13, "123456789") + "-" + r(64, HX),
    "slack webhook": "https://hooks.slack.com/services/T" + r(10, UN) + "/B" + r(10, UN) + "/" + r(24),
    "discord bot": "MT" + r(24) + "." + r(6, U) + "." + r(38, U),
    "discord webhook": "https://discord.com/api/webhooks/" + r(19, "123456789") + "/" + r(68, U),
    "teams webhook": "https://acme.webhook.office.com/webhookb2/" + uuid() + "@" + uuid() + "/IncomingWebhook/" + r(32, HX) + "/" + uuid(),
    "telegram": r(10, "123456789") + ":AA" + r(33, U),
    "sendgrid": "SG." + r(22, U) + "." + r(43, U),
    "resend": "re_" + r(8) + "_" + r(24),
    "brevo": "xkeysib-" + r(64, HX) + "-" + r(16),
    "mailgun": "key-" + r(32, HX),
    "mailchimp": r(32, HX) + "-us14",
    "twilio key": "SK" + r(32, HX),
    "notion": "ntn_" + r(11, "123456789") + r(35),
    "notion old": "secret_" + r(43),
    "linear": "lin_api_" + r(40),
    "airtable": "pat" + r(14) + "." + r(64, HX),
    "figma": "figd_" + r(40, U),
    "atlassian": "ATATT3xFfGF0" + r(180, U) + "=" + r(8, UN),
    "bitbucket": "ATBB" + r(32),
    "asana": "2/" + r(16, "123456789") + "/" + r(16, "123456789") + ":" + r(32, HX),
    "postman": "PMAK-" + r(24, HX) + "-" + r(34, HX),
    "hubspot": "pat-na1-" + uuid(),
    "vercel": "vcp_" + r(56),
    "supabase pat": "sbp_" + r(40, HX),
    "supabase secret": "sb_secret_" + r(22, U) + "_" + r(8, U),
    "neon": "napi_" + r(64, LN),
    "planetscale": "pscale_tkn_" + r(43, U),
    "planetscale pw": "pscale_pw_" + r(43, U),
    "render": "rnd_" + r(28),
    "netlify": "nfp_" + r(36),
    "flyio": "fm2_" + r(120, AN + "+/"),
    "heroku": "HRKU-AA" + r(58, U),
    "digitalocean": "dop_v1_" + r(64, HX),
    "cloudflare user": "cfut_" + r(48),
    "cloudflare origin": "v1.0-" + r(24, HX) + "-" + r(146, HX),
    "npm": "npm_" + r(36),
    "pypi": "pypi-AgEIcHlwaS5vcmc" + r(150, U),
    "docker": "dckr_pat_" + r(27, U),
    "rubygems": "rubygems_" + r(48, HX),
    "circleci": "CCIPAT_" + r(22) + "_" + r(40, HX),
    "terraform": r(14) + ".atlasv1." + r(67, U),
    "pulumi": "pul-" + r(40, HX),
    "databricks": "dapi" + r(32, HX),
    "vault": "hvs." + r(95, U),
    "doppler": "dp.pt." + r(43),
    "grafana": "glsa_" + r(32) + "_" + r(8, HX),
    "grafana cloud": "glc_" + r(100, AN + "+/"),
    "newrelic": "NRAK-" + r(27, UN),
    "sentry": "sntrys_eyJpYXQiO" + r(100, AN + "+/") + "_" + r(43, AN + "+/"),
    "sentry user": "sntryu_" + r(64, HX),
    "tailscale": "tskey-auth-" + r(17) + "-" + r(32),
    "1password": "ops_eyJ" + r(260, AN + "+/"),
    "age": "AGE-SECRET-KEY-1" + r(58, "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L"),
    "prefect": "pnu_" + r(36),
    "openshift": "sha256~" + r(43, U),
    "artifactory": "AKCp" + r(69),
    "sourcegraph": "sgp_" + r(16, HX) + "_" + r(40, HX),
    "buildkite": "bkua_" + r(40, HX),
    "posthog personal": "phx_" + r(43),
    "clerk/stripe-like": "sk_test_" + r(42),
    "launchdarkly": "sdk-" + uuid(),
    "dynatrace": "dt0c01." + r(24, UN) + "." + r(64, UN),
    "contentful": "CFPAT-" + r(43, U),
    "mapbox": "sk.eyJ1Ijoi" + r(60) + "." + r(22, U),
    "aws id": "AKIA" + r(16, string.ascii_uppercase + "234567"),
    "aws bedrock": "ABSK" + r(120, AN + "+/"),
    "azure ad": r(3) + "8Q~" + r(34, U),
    "azure openai": r(52) + "JQQJ99" + r(26),
    "alibaba": "LTAI" + r(20),
    "yandex": "AQVN" + r(36, U),
    "facebook": "EAAC" + r(150),
    "jwt": "eyJ" + r(20) + ".eyJ" + r(60) + "." + r(43, U),
    "pgp": "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n" + "\n".join(r(64, AN + "+/") for _ in range(8)) + "\n-----END PGP PRIVATE KEY BLOCK-----",
    "ssh": "-----BEGIN OPENSSH PRIVATE KEY-----\n" + "\n".join(r(70, AN + "+/") for _ in range(6)) + "\n-----END OPENSSH PRIVATE KEY-----",
    "xprv": "xprv9s21ZrQH143K" + r(95, "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"),
}

P = "Tq8" + r(6) + "x2"
H = r(32, HX)
S = r(40, AN + "+/")
# Ways to write a password or a key, and the part that has to go
CONTEXTS = {  # text, the value that must go
    "env": (f"DB_PASSWORD={P}\n", P),
    "env quoted": (f"MY_SECRET='{P}'", P),
    "yaml": (f"database:\n  password: {P}\n", P),
    "yaml quoted": (f'  client_secret: "{H}"', H),
    "toml": (f'password = "{P}"', P),
    "ini colon": (f"password : {P}", P),
    "json": (json.dumps({"db": {"password": P, "port": 5432}}), P),
    "json camel": (json.dumps({"apiKey": H}, separators=(",", ":")), H),
    "json indented": (json.dumps({"client_secret": H}, indent=2), H),
    "json in json": (json.dumps({"content": json.dumps({"password": P})}), P),
    "python": (f'connect(host="db", password="{P}")', P),
    "python dict": (str({"password": P}), P),
    "python attr": (f'self.password = "{P}"', P),
    "js const": (f'const apiKey = "{H}";', H),
    "js object": (f"{{ apiKey: '{H}' }}", H),
    "js member": (f'config.apiKey = "{H}"', H),
    "typed": (f'API_TOKEN: str = "{H}"', H),
    "go": (f'password := "{P}"', P),
    "ruby": (f"  :password => '{P}'", P),
    "php": (f"'password' => '{P}',", P),
    "php define": (f"define('DB_PASSWORD', '{P}');", P),
    "xml": (f"<password>{P}</password>", P),
    "xml attr": (f'<add key="Password" value="{P}" />', P),
    "java props": (f"spring.datasource.password={P}", P),
    "docker -e": (f"docker run -e POSTGRES_PASSWORD={P} pg", P),
    "aws file": (f"aws_secret_access_key = {S}", S),
    "aws session": ("aws_session_token = " + (t := r(200, AN + "+/")), t),
    "bearer": (f"Authorization: Bearer {H}", H),
    "bearer json": (json.dumps({"Authorization": f"Bearer {H}"}), H),
    "bearer curl": (f'curl -H "Authorization: Bearer {H}" https://x.test', H),
    "token header": (f"Authorization: token {H}", H),
    "basic": ("Authorization: Basic " + (w2 := r(28)), w2),
    "x-api-key": (f"X-API-Key: {H}", H),
    "x-api-key curl": (f"curl -H 'x-api-key: {H}' https://x.test", H),
    "cookie": (f"Cookie: sessionid={H}; theme=dark", H),
    "set-cookie": (f"Set-Cookie: session={H}; Path=/; HttpOnly", H),
    "curl, quoted apart": (f"curl -X POST \\\n  --user admin:'{P}' https://x.test", P),
    "curl, no user": (f'curl -u ":{P}" https://x.test', P),
    "other login": (f"Authorization: Api-Token {H}", H),
    "letters only": ('SECRET_KEY = "yqDVtkqPECriaLRi"', "yqDVtkqPECriaLRi"),
    "makefile": (f"API_TOKEN ?= {H}", H),
    "curl -u": (f"curl -u admin:{P} https://x.test", P),
    "--password": (f"mysqldump --password={P} app", P),
    "--password space": (f"tool login --password {P}", P),
    "--token": (f"vercel deploy --token {H}", H),
    "mysql -p": (f"mysql -u root -p{P} app", P),
    "sshpass": (f"sshpass -p {P} ssh a@b", P),
    "pgpass": (f"db.test:5432:app:admin:{P}", P),
    "netrc": (f"machine x.test login me password {P}", P),
    "url login": (f"postgres://app:{P}@db.test/app", P),
    "url user-token": (f"https://{H}@github.com/a/b.git", H),
    "url param": (f"https://x.test/v1?api_key={H}&q=1", H),
    "url param called key": (f"401 Unauthorized for url: https://x.test/v1?q=1&key={H}", H),
    "url param in a web page": (f"https://x.test/v1?q=1&amp;key={H}&amp;b=2", H),
    "url param in json from go": (f"https://x.test/v1?q=1\\u0026appid={H}\\u0026b=2", H),
    "database address with the password at the end": (f"could not connect to postgresql://db.test/shop?user=ann&password={P}", P),
    "a printed login": (f"BasicAuth(login='ann', password='{P}', encoding='latin1')", P),
    "url token": (f"https://x.test/cb?access_token={H}", H),
    "url login bad chars": ("postgres://app:p#Q9w!z@db.test/app", "p#Q9w!z"),
    "jdbc": (f"jdbc:mysql://db/app?user=a&password={P}", P),
    "dsn": (f"host=db user=app password={P} dbname=x", P),
    "ado": (f"Server=db;User Id=sa;Password={P};Encrypt=true", P),
    "azure storage": ("DefaultEndpointsProtocol=https;AccountName=a;AccountKey=" + (k := r(86, AN + "+/") + "==") + ";EndpointSuffix=core.windows.net", k),
    "service bus": ("Endpoint=sb://a/;SharedAccessKeyName=R;SharedAccessKey=" + (q := r(43, AN + "+/") + "="), q),
    "npmrc": ("//registry.npmjs.org/:_authToken=" + (u := uuid()), u),
    "docker config": (json.dumps({"auths": {"x.test": {"auth": (a := r(40))}}}), a),
    "k8s": ("data:\n  password: " + (v := r(16) + "=="), v),
    "said": (f"The password is {P}", P),
    "said 2": (f"use {P} as the password", P),
    "log": (f"2026-01-02 INFO connecting with password={P} to db", P),
    "table": (f"| DB_PASSWORD | {P} |", P),
    "printenv": (f"STRIPE_KEY={H}", H),
    "env _KEY": (f"DATADOG_APP_KEY={H}", H),
    "env uuid": ("HEROKU_API_KEY=" + (w := uuid()), w),
    "pw letters": ("DB_PASSWORD=correcthorsebattery", "correcthorsebattery"),
    "otp": ("otpauth://totp/x?secret=" + (o := r(32, string.ascii_uppercase + "234567")), o),
}


@pytest.mark.parametrize("service", KEYS)
def test_the_keys_of_many_services_are_recognised(service):
    key = KEYS[service]
    assert content(f"here is {key} ok").startswith("here is [hidden:FOUND_")
    assert key not in guard().scrub(f'log line "{key}"')[0]


@pytest.mark.parametrize("way", CONTEXTS)
def test_a_password_is_found_however_it_is_written(way):
    text, secret = CONTEXTS[way]
    assert secret not in guard().scrub(text)[0]
    assert secret not in content(text)
    assert secret not in content(json.dumps({"result": text}))  # a tool that answers in JSON


ORDINARY = f"""commit {h(40)}
Merge: {h(7)} {h(7)}
"integrity": "sha512-{b(64)}",
"resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz#{h(40)}"
sha256:{h(64)}
FROM python:3.13@sha256:{h(64)}
{h(64)}  file.tar.gz
{h(32)}  file.zip
ETag: "{h(32)}"
request id: {uuid()}
session_id={uuid()}
"conversation_id": "{uuid()}"
"id": "msg_01{h(22)}", "tool_use_id": "toolu_01{h(22)}"
"id": "chatcmpl-{h(28)}", "system_fingerprint": "fp_{h(10)}"
"call_id": "call_{b(18)}", "response_id": "resp_{h(48)}"
"next_page_token": "{b(60)}"
nextPageToken: "{b(60)}"
"cursor": "{b(40)}", "continuation_token": "{b(40)}"
max_tokens=4096, token_count: 128000, total_tokens = 1234567
"usage": {{"input_tokens": 12034, "output_tokens": 220}}
"prompt_cache_key": "user-{h(24)}"
cache_key = "linux-pip-{h(64)}"
idempotency_key: {uuid()}
primary_key=True, foreign_key="users.id", sort_key = "created_at#2025"
S3 key: uploads/2025/12/{uuid()}.png
"object_key": "uploads/2025/12/{uuid()}.png"
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{b(32)} me@laptop
SHA256:{b(32)[:-1]}
ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ{b(250)}
public_key = "{b(32)}"
"publishableKey": "pk_live_{h(24)}"
PUBLIC_KEY=MIIBIjANBgkq{b(200)}
password: str, token: Optional[str] = None
password=os.environ["DB_PASSWORD"], token=settings.OAUTH2_TOKEN
password = get_password2(user)
apiKey: isApiKeyProvider ? await getKey() : null
- (id)hf_requiredCharacteristicTypesForDisplayMetadata;
https://github.com/xoxa-nyc/xoxa-nyc.github.io/blob/master/README.md
<input type="hidden" name="authenticity_token" value="{b(48)}">
"accessor":"rA1wk0Y45YCufyfq", report_access_id: e8e4df51-2054-49b0-ab1c-516ac95c691d
credentialsId: 'ff083f76-7804-4ef1-80e4-fe975bb9141b'
token = tokens[i+1]
api_key = config.api_key_v2
API_KEY=your-api-key-here1
API_KEY=<your key 1>
api_key="YOUR_API_KEY_123"
https://shop.example/list?key=summer-sale-shoes&page=2
https://files.example/get?key=uploads/2026/annual-report.pdf&v=3
api_key: ${{OPENAI_API_KEY}}
password: "{{{{ vault_db_password_1 }}}}"
OPENAI_API_KEY=sk-...
OPENAI_API_KEY=sk-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
export AWS_SECRET_ACCESS_KEY=$AWS_SECRET_2
The password is required for step 2 and the token is valid for 30 days.
Your password must be at least 8 characters, e.g. with 1 number.
The secret to baking bread is time: 18-24 hours.
The api key was rotated on 2025-12-01T10:00:00Z.
token is expired since 2025-12-01
password was changed 3 times
Use OAuth2 as the auth method. Use utf-8 as the token encoding.
--token-file /etc/token2 --password-stdin --key-name main2
--auth-type oauth2-proxy-v7
Authorization: Bearer <token1>
Authorization: Bearer $TOKEN2
Authorization: AWS4-HMAC-SHA256 Credential=x
WWW-Authenticate: Basic realm="area51"
Set-Cookie: theme=dark2; Path=/
| Token | Meaning2 |
| password | varchar(255) |
| api_key | string (32) |
password VARCHAR(255) NOT NULL
<password>changeme1</password>
<input type="password" name="password2" id="password2">
<label for="password1">Password</label>
"password": "string", "password_confirmation": "same2password"
passwordHash: {h(64)}
password_reset_url: https://x.test/reset/1
password_min_length=12, password_policy = "TLS13-only"
author: jane2@example.org, authors = ["a1b2"]
key: value1
keyboard: qwerty12345678
"keyCode": 13, "key": "ArrowLeft2"
monkey=1234567890123
token: 1234567890
"token": "The", "token_id": 464, "logprob": -0.31622776
tokenizer = "cl100k_base"
secretary: Jane Doe 2nd
docker run -p 8080:80 -u 1000:1000 nginx:1.27
curl -u user:$PASSWORD https://x.test
rsync -avz -p host1:/var/www2 .
mysql -u root -p app_database2
git@github.com:org/repo2.git
https://github.com/org/repo/blob/{h(40)}/src/a.py#L10-L20
https://example.org/a?utm_source=x&id={uuid()}&v=2
https://b.s3.amazonaws.com/k.png?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=ASIAQ3EGWX5TL2BZ7PVD/20250101/us-east-1&X-Amz-Security-Token={b(300)}&X-Amz-Signature={h(64)}
data:image/png;base64,{b(400)}
arn:aws:iam::123456789012:role/app-role-2
projects/my-project-1/secrets/db-password/versions/3
C:\\\\Users\\\\me\\\\AppData\\\\Local\\\\token2.txt
sk-learn-contrib-extras-for-pandas-2 sk-button-primary-large-rounded-v2
risk_assessment_model_version_20250101 ak_translate_dataset_v2_final
token-classification-model-base-v2
bert-base-uncased-finetuned-sst-2-english meta-llama/Llama-3.3-70B-Instruct-Turbo
key-value-store-implementation-v2-final-build pat-riots-na1-something
dapper-dan-the-man-of-the-hour-2025 re_compile_pattern_with_flags_v2
2025-12-25 08:00:01,234 INFO [auth] token refresh ok in 12ms user=42
Secret name: prod/db/password-2 (created 2024-01-01)
"secretName": "wildcard-tls-2025", "secretKeyRef": {{"name": "db-creds-2", "key": "password1"}}
"auth": "oauth2", "authType": "bearer2", "author": "J2EE Team"
cookie: accept all cookies v2
"""


@pytest.mark.parametrize("line", ORDINARY.strip().split("\n"))
def test_ordinary_text_is_left_alone(line):
    assert guard().scrub(line) == (line, [])
    assert content(line) == line


def test_pictures_are_left_alone():
    for size in (100, 3_000, 300_000):
        for encode in (base64.b64encode, base64.urlsafe_b64encode):
            picture = encode(R.randbytes(size)).decode()
            assert guard().scrub(picture) == (picture, [])


def test_a_big_sound_file_goes_out_quickly_and_whole():
    sound = R.randbytes(5_000_000)
    form = 'Content-Disposition: form-data; name="{}"\r\n\r\n'
    body = f"--B\r\n{form.format('prompt')}the password is {P}\r\n--B\r\n{form.format('file')}".encode() + sound + b"\r\n--B--\r\n"
    start = time.process_time()
    change = guard().outgoing("https://api.openai.com/v1/audio/transcriptions", [("Content-Type", "multipart/form-data; boundary=B")], body)
    assert time.process_time() - start < 3
    assert change.body == body.replace(P.encode(), b"[hidden:FOUND_PASSWORD]")


def test_a_link_the_provider_has_to_open_keeps_its_token():
    link = "https://files.example.org/cat.png?token=" + r(40)
    parts = [{"type": "image_url", "image_url": {"url": link}}, {"type": "image", "source": {"type": "url", "url": link}}]
    body = {"model": "m", "messages": [{"role": "user", "content": parts}]}
    assert guard().outgoing(AI, [], json.dumps(body).encode()) is None
    assert content(f"I got {link}") == "I got https://files.example.org/cat.png?token=[hidden:FOUND_token]"


def test_named_fields_of_a_request_count_too():
    body = {"model": "m", "input": "hi", "metadata": {"db_password": P}}
    assert P.encode() not in guard().outgoing(AI, [], json.dumps(body).encode()).body


def test_an_uploaded_file_with_a_request_per_line():
    texts = [f"Authorization: Bearer {P}", f'<add key="Password" value="{P}"/>', f'{{"note": "password: {P}"}}', "Nothing here"]
    lines = "\n".join(json.dumps({"body": {"model": "m", "messages": [{"role": "user", "content": text}]}}) for text in texts)
    head, tail = '--B\r\nContent-Disposition: form-data; name="file"; filename="a.jsonl"\r\n\r\n', "\r\n--B--\r\n"
    change = guard().outgoing("https://api.openai.com/v1/files", [("content-type", "multipart/form-data; boundary=B")], (head + lines + tail).encode())
    out = change.body.decode()
    assert out.startswith(head)
    assert out.endswith(tail)
    got = [json.loads(line)["body"]["messages"][0]["content"] for line in out[len(head) : -len(tail)].split("\n")]
    assert [re.sub(r"\[hidden:\w+\]", P, text) for text in got] == texts
    assert all("[hidden:" in text for text in got[:3])


ESC = "\x1b["


@pytest.mark.parametrize(
    "text",
    [
        f"{ESC}32m{{}}{ESC}0m",
        f"{ESC}01;31m{ESC}K{{}}{ESC}m{ESC}K",
        "\\u001b[32m{}\\u001b[0m",
        "\\x1b[1;38;5;12m{}",
        "?next=https%3A%2F%2Fx.example%3Ftoken%3D{}%26a",
        "\\u0022{}\\u0022",
        "a\t{}\tb",
        "a\r\n{}\r\n",
    ],
)
def test_a_key_right_after_a_color_or_a_numbered_character(text):
    key = "ghp_" + r(36)
    for value in (text, json.dumps(text), json.dumps(json.dumps(text))):
        assert guard().scrub(value.replace("{}", key))[0] == value.replace("{}", "[hidden:FOUND_GITHUB]")


@pytest.mark.parametrize(
    "text",
    [
        f"{ESC}34mDB_PASSWORD{ESC}0m={ESC}32m{P}{ESC}0m",
        f'{ESC}94m"password"{ESC}39;49;00m:{ESC}37m {ESC}39;49;00m{ESC}33m"{P}"{ESC}39;49;00m',
        f"DB_PASSWORD={ESC}01;31m{ESC}K{P[:4]}{ESC}m{ESC}K{P[4:]}",
        f"{ESC}4mpostgres://app:{P}@db{ESC}24m/shop",
    ],
)
def test_a_password_between_colors(text):
    for value in (text, json.dumps({"model": "m", "input": text})):
        out = guard().scrub(value)[0]
        assert "[hidden:" in out
        assert P not in out.replace("\\u001b", "\x1b").replace(ESC, "").replace("01;31mK", "").replace("mK", "")


@pytest.mark.parametrize("write", [lambda key: "".join(f"\\u{ord(c):04x}" for c in key), lambda key: f"\\u{ord(key[0]):04X}{key[1:]}", lambda key: key.replace("/", "\\/")])
def test_other_ways_to_write_a_key_in_json(write):
    for key in ("ghp_" + r(20) + "1" + r(15), "https://hooks.slack.com/services/T0" + r(9, string.digits) + "/B0" + r(9, string.digits) + "/" + r(24)):
        body = '{"model": "m", "messages": [{"role": "tool", "content": "it is KEY ok"}]}'.replace("KEY", write(key))
        out = guard().outgoing("https://api.openai.com/v1/chat/completions", [], body.encode())
        assert re.fullmatch(r"it is \[hidden:\w+\] ok", json.loads(out.body)["messages"][0]["content"])
    body = '{"model": "m", "input": "a \\/ b \\u0026 c \\ud83d"}'
    assert guard().outgoing("https://api.openai.com/v1/responses", [], body.encode()) is None


def test_a_known_key_in_the_json_of_php_and_go():
    g = guard()
    g.add("SHOP_KEY", "aB3/xY7&kL9<mN2")
    for text in ('{"k":"aB3\\/xY7&kL9<mN2"}', '{"k":"aB3/xY7\\u0026kL9\\u003cmN2"}'):
        assert g.scrub(text)[0] == '{"k":"[hidden:SHOP_KEY]"}'
        assert "aB3" not in g.scrub(json.dumps({"tool": text}))[0]


@pytest.mark.parametrize("option", ["--api-key", "--password", "--token", "--db-password", "--client-secret"])
@pytest.mark.parametrize("value", [P, "q7" + r(22) + "9"])
def test_an_option_whose_value_is_the_next_item(option, value):
    args = ["tool", "-v", option, value, "--name", "shop"]
    clean = ["tool", "-v", option, "MARK", "--name", "shop"]
    for write in (
        json.dumps,
        lambda x: json.dumps(x, indent=2),
        repr,
        lambda x: json.dumps(json.dumps(x)),
        lambda x: "CMD " + json.dumps(x),
        lambda x: "args:\n" + "".join(f"  - {item}\n" for item in x),
        lambda x: json.dumps("args:\n" + "".join(f'  - "{item}"\n' for item in x)),
        lambda x: "<array>\n" + "".join(f"  <string>{item}</string>\n" for item in x) + "</array>",
    ):
        assert re.sub(r"\[hidden:\w+\]", "MARK", guard().scrub(write(args))[0]) == write(clean)
    use = {"type": "tool_use", "id": "a", "name": "run", "input": {"args": args}}
    call = {"id": "a", "type": "function", "function": {"name": "run", "arguments": json.dumps({"args": args})}}
    for message in ({"role": "assistant", "content": [use]}, {"role": "assistant", "tool_calls": [call]}):
        change = guard().outgoing("https://api.openai.com/v1/chat/completions", [], json.dumps({"model": "m", "messages": [message]}).encode())
        assert change and value not in change.body.decode()


@pytest.mark.parametrize("text", [f'["curl", "-u", "app:{P}", "https://x.example"]', f"['sshpass', '-p', '{P}', 'ssh', 'x']", f'["mysql", "-uroot", "-p{P}", "shop"]'])
def test_a_login_in_a_command_that_is_a_list(text):
    assert guard().scrub(text)[0] == text.replace(P, "[hidden:FOUND_PASSWORD]")


@pytest.mark.parametrize(
    "text",
    [
        'parser.add_argument("--password", "--sha256sum1")',
        "- --password\n- --sha256sum1\n",
        "tool --password --sha256sum1",
        '["--password", "$DB_PASS_1"]',
        "tool --password $DB_PASS_1",
        "DB_PASSWORD=%DB_PASS_1%",
        "password: $env:DB_PASS_1",
        '["--token-file", "/run/secrets/x1"]',
        '["--port", "8080", "--host", "db1.internal"]',
        "http://localhost:8080",
        "docker://python:v3-slim1a2B",
        "see docker://shop:1.2.3-rc1...",
    ],
)
def test_options_and_variables_without_a_secret_stay(text):
    assert guard().scrub(text)[0] == text


@pytest.mark.parametrize("end", ["", "...", "…", " [truncated]", "\n... (12 lines more)"])
def test_a_login_or_an_amazon_key_that_is_cut_off(end):
    aws = "q7Zk3vQ9/xT7mB2nR5wY8cL4d/F6gH1jP0sAuEiO"
    for size in range(16, 40):
        assert guard().scrub(f"aws_secret_access_key={aws[:size]}{end}")[0] == f"aws_secret_access_key=[hidden:FOUND_aws_secret_access_key]{end}"
    assert guard().scrub(f"postgres://app:{P}{end}")[0] == f"postgres://app:[hidden:FOUND_PASSWORD]{end}"
    assert guard().scrub(f'"{"ghp_" + r(20)}"')[0] == '"[hidden:FOUND_KEY]"'


def test_a_short_password_that_is_cut_off_is_hidden():
    g = guard()
    g.add("DB_PASSWORD", "vK9#mTq2/xLw7pZ")
    for size in range(8, 15):
        assert g.scrub("it is vK9#mTq2/xLw7pZ"[: 6 + size] + "...")[0] == "it is [hidden:DB_PASSWORD]..."
        assert g.scrub("..." + "vK9#mTq2/xLw7pZ"[-size:] + " and more")[0] == "...[hidden:DB_PASSWORD] and more"
    for usual in ("winter-2024-shop", "postgres-14-prod", "abc123456789012", "Summer2024!!xy", "2024-12-25-a1", "eu-west-1-bucket9"):
        assert _find.parts(usual) == ()


COMMANDS = [
    "docker login -u me -p {} registry.example.com",
    "docker login --username me --password {}",
    "docker login -p{} -u me",
    "mysql -u root -p{} shop",
    "sshpass -p {} ssh me@x",
    "openssl rsa -pass pass:{} -in k",
    "echo {} | docker login -u me --password-stdin",
    "redis-cli -h db -a {} ping",
    "mongosh -u root -p {} --authenticationDatabase admin",
    "mongodump -u root -p{} -d x",
    "sqlcmd -S db -U sa -P {}",
    "sqlcmd -S db -U sa -P '{}' -Q 'select 1'",
    "az login --service-principal -u app -p {} --tenant t",
    "aws configure set aws_secret_access_key {}",
    "aws configure set aws_session_token {}",
    "kubectl create secret generic x --from-literal=password={}",
    "kubectl create secret generic x --from-literal=api-key={}",
    "gh secret set DEPLOY_KEY --body {}",
    "gh secret set API_TOKEN -b {}",
    "heroku config:set API_TOKEN={}",
    "fly secrets set DB_PASSWORD={}",
    "setx API_KEY {}",
    'setx API_KEY "{}"',
    "$env:API_KEY = '{}'",
    "npm config set //registry.npmjs.org/:_authToken {}",
    "npm config set _authToken {}",
    "openssl enc -aes-256-cbc -pass pass:{} -in a",
    "openssl pkcs12 -in a.p12 -passin pass:{}",
    "htpasswd -bc .htpasswd me {}",
    "ALTER USER app WITH PASSWORD '{}';",
    "CREATE USER 'app'@'%' IDENTIFIED BY '{}';",
    "CREATE ROLE app LOGIN PASSWORD '{}'",
    "SET PASSWORD FOR 'app' = PASSWORD('{}');",
    "ldapsearch -D cn=admin -w {} -b dc=x",
    "smbclient //srv/share -U me%{}",
    "mount -t cifs //s/x /m -o username=me,password={}",
    "vault login {}",
    "vault kv put secret/x password={}",
    "ansible-playbook x.yml -e ansible_password={}",
    "ansible-playbook x.yml -e 'db_password={}'",
    'psql "host=db user=app password={}"',
    "PGPASSWORD={} psql -h db",
    "mysqldump -u root --password={} shop",
    "wget --user=me --password={} https://x",
    "wget --http-password={} https://x",
    "curl -u me:{} https://x",
    "curl --user 'me:{}' https://x",
    "curl -H 'X-Api-Key: {}' https://x",
    "curl -d 'username=me&password={}' https://x",
    "http -a me:{} https://x",
    "ftp ftp://me:{}@x/",
    "lftp -u me,{} ftp.x",
    "expect -c 'send \"{}\\r\"'",
    "ssh-keygen -t rsa -N '{}' -f k",
    "ssh-keygen -p -P '{}' -N '' -f k",
    "zip -P {} a.zip b",
    "unzip -P {} a.zip",
    "7z x -p{} a.7z",
    "gpg --batch --passphrase {} -d a.gpg",
    "git clone https://me:{}@github.com/a/b",
    "git clone https://oauth2:{}@gitlab.com/a/b",
    "twine upload -u __token__ -p {} dist/*",
    "poetry config pypi-token.pypi {}",
    "poetry config http-basic.x me {}",
    "pip config set global.index-url https://me:{}@pypi.x/simple",
    "composer config http-basic.x me {}",
    "sudo -S <<< '{}'",
    "echo '{}' | sudo -S ls",
    "echo me:{} | chpasswd",
    "useradd -p {} me",
    "influx -username me -password {}",
    "nmcli dev wifi connect x password {}",
    "networksetup -setairportnetwork en0 x {}",
    "security add-generic-password -a me -s x -w {}",
    "keytool -storepass {} -list",
    "java -Djavax.net.ssl.keyStorePassword={} -jar a",
    "mvn -Dpassword={} deploy",
    "terraform apply -var='db_password={}'",
    "terraform apply -var db_password={}",
    "helm install x y --set auth.password={}",
    "helm install x y --set postgresql.auth.postgresPassword={}",
    "docker run -e POSTGRES_PASSWORD={} postgres",
    "docker build --build-arg NPM_TOKEN={} .",
    "snowsql -a x -u me --password {}",
    "sqlplus me/{}@db",
    "bcp x out y -U sa -P {}",
    "ngrok config add-authtoken {}",
    "ngrok authtoken {}",
    "stripe login --api-key {}",
    "sentry-cli --auth-token {} releases",
    "wandb login {}",
    "huggingface-cli login --token {}",
    "cargo login {}",
    "nuget push a.nupkg -ApiKey {}",
    "dotnet nuget push a.nupkg -k {} -s x",
    "rails credentials:edit --master-key={}",
    "The password for the admin user is {}",
    "Password: {}",
    "pwd: {}",
    "user: me pass: {}",
    "login: me@example.com / {}",
    "The account is admin / {}, and it works.",
    "net use Z: \\\\files\\shop {} /user:me",
    'curl -H "Authorization: Bearer {}" https://x.example',
]


@pytest.mark.parametrize("command", COMMANDS)
def test_a_password_in_a_command(command):
    for value in (P, r(9) + "7x" + r(12)):
        text = command.replace("{}", value)
        assert re.sub(r"\[hidden:\w+\]", "{}", guard().scrub(text)[0]) == command
        out = guard().scrub(json.dumps({"command": text}))[0]
        assert value not in out and json.loads(out)
        assert value not in guard().scrub("log: " + json.dumps(f"cd shop\n{text}\nls"))[0]  # where \n comes right before the command


def test_a_token_in_an_address():
    for text in ("git clone https://{}@git.example.com/a.git", "curl https://{}:@api.example.com/v1", "redis://{}@cache:6379"):
        assert guard().scrub(text.format(r(12) + "7x" + r(12)))[0] == text.format("[hidden:FOUND_TOKEN]")


def test_a_command_over_several_lines():
    for text in (f"docker login \\\n  -u me \\\n  -p {P} \\\n  registry.example.com", f"curl -s \\\n  -u app:{P} \\\n  https://x.example"):
        for write in (str, json.dumps, lambda x: "log: " + json.dumps(x), lambda x: "log: " + json.dumps(json.dumps(x))):
            assert guard().scrub(write(text))[0] == write(text).replace(P, "[hidden:FOUND_PASSWORD]")
    text = "docker login\npatch -p abc12345x\n"
    assert guard().scrub(text)[0] == text and guard().scrub("log: " + json.dumps(text))[0] == "log: " + json.dumps(text)


@pytest.mark.parametrize(
    "text",
    [
        "docker run -d --name mongo1 -p 27017:27017 mongo:7.0.2-jammy",
        "docker login -u me registry.example.com && docker run -p 8080:80 app:v1.2",
        "docker login -u me -p $DOCKER_PASS_1 registry.example.com",
        "az login --service-principal -u $APP_ID1 -p $APP_PASS1",
        "ssh-keygen -t ed25519 -N '' -f id_ed25519",
        "zip -r a.zip src2 -x '*.pyc'",
        "echo python3.12 | tee .python-version",
        "echo $DOCKER_PASS1 | docker login -u me --password-stdin",
        "git config user.signingkey 3AA5C34371567BD2",
        "git config --global core.editor vim9script",
        "aws configure set region us-east-1",
        "aws configure set aws_access_key_id $KEY_1",
        "setx PATH C:\\Python312",
        "ALTER TABLE users ADD COLUMN password_v2 varchar(255) DEFAULT 'none';",
        "ALTER USER app WITH PASSWORD '$APP_PASS1';",
        "IDENTIFIED BY 'your_password1'",
        "net user me /active:yes",
        "vault login -method=oidc",
        "cargo login --registry x1",
        'send "python3 -V1\\r"',
        "redis-cli -h db1 -p 6379 ping",
        "ldapsearch -x -h ldap1.example.com",
        "the -token-file and -password-file options",
        "tar -xzf a1b2c3d4e5.tgz",
    ],
)
def test_a_command_without_a_password_stays(text):
    assert guard().scrub(text)[0] == text


def test_a_long_history_is_only_searched_once():
    one, text = guard(), "The quick brown fox, 42 times = fun: yes. token: none " * 20_000 + f"password={P}"
    times = []
    for _ in range(4):
        start = time.process_time()
        assert P not in content(text, one)
        times.append(time.process_time() - start)
    assert min(times[2:]) < times[0]


@pytest.mark.parametrize(
    "text",
    [
        "a" * 200_000,
        "a-" * 100_000,
        "key=" * 50_000,
        "x:1" * 50_000,
        "-----BEGIN PRIVATE KEY-----\n" * 15_000,
        "-----END PRIVATE KEY-----\n" * 15_000,
        "ghp_" * 50_000,
        "Cookie: " * 25_000,
        "@a.bkey=" * 25_000,
        "token" * 40_000,
        "?token=" * 28_000,
        "a1.api_key=" * 18_000,
        "abcdefgh\n" * 20_000,
        "curl " * 30_000,
        "1 " * 100_000,
        "a.b@" * 40_000,
    ],
)
def test_strange_text_does_not_take_long(text):
    start = time.process_time()
    guard(personal=True).scrub(text)
    assert time.process_time() - start < 3


@pytest.mark.parametrize(
    "name",
    [
        "OPENAI_API_KEY",
        "DB_PASSWORD",
        "PGPASSWORD",
        "MYSQL_PWD",
        "POSTGRES_PW",
        "REDIS_AUTH",
        "NPM_AUTH_TOKEN",
        "NPM_CONFIG__AUTH",
        "JWT_SIGNING",
        "JWT",
        "SESSION_COOKIE",
        "AUTH_COOKIE",
        "DJANGO_SECRET",
        "SECRET_KEY_BASE",
        "RAILS_MASTER_KEY",
        "ENCRYPTION_SALT",
        "HASH_SALT",
        "TOTP_SEED",
        "WALLET_MNEMONIC",
        "SEED_PHRASE",
        "PRIVATE_KEY",
        "AZURE_STORAGE_SAS",
        "WEBHOOK_SIGNATURE",
        "TWITTER_BEARER",
        "BEARER",
        "API_CREDS",
        "GCP_CREDENTIALS",
        "SMTP_PASS",
        "LDAP_BIND_PASS",
        "TWILIO_AUTH",
        "OKTA_CLIENT_SECRET",
        "apiKey",
        "dbPassword",
        "X_API_KEY",
        "HTTP_BASIC_AUTH",
        "BASIC_AUTH",
        "VAULT_UNSEAL",
        "ANSIBLE_VAULT_PASS",
        "SSHPASS",
        "MAILGUN_KEY",
        "DATADOG_KEY",
        "SLACK_SIGNING_SECRET",
        "RESTIC_PASSWORD",
        "GPG_PASSPHRASE",
        "KEYSTORE_PASS",
        "ADMIN_PASSWD",
        "ACCOUNT_KEY",
        "AZURE_ACCOUNTKEY",
        "STORAGE_ACCOUNTKEY",
        "SECRETKEY",
        "ACCESSTOKEN",
        "AUTHTOKEN",
    ],
)
def test_names_of_secrets(name):
    assert _secrets.from_setting(name, "q7Rk2mZp9XwL4tBv8NcD")


@pytest.mark.parametrize(
    "name",
    [
        "PATH",
        "HOME",
        "USER",
        "SHELL",
        "PWD",
        "OLDPWD",
        "LANG",
        "TERM",
        "KEYBOARD_LAYOUT",
        "SSH_AUTH_SOCK",
        "XAUTHORITY",
        "AUTHOR",
        "AUTH_TYPE",
        "AUTH_URL",
        "TOKENIZERS_PARALLELISM",
        "MAX_TOKENS",
        "TOKEN_LIMIT",
        "PUBLIC_KEY",
        "NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY",
        "COOKIE_DOMAIN",
        "COOKIE_NAME",
        "SESSION_ID",
        "TERM_SESSION_ID",
        "JWT_ALGORITHM",
        "JWT_ISSUER",
        "JWT_AUDIENCE",
        "PYTHONHASHSEED",
        "KEY_FILE",
        "SSL_CERT_FILE",
        "GOOGLE_APPLICATION_CREDENTIALS_FILE",
        "SIGNATURE_VERSION",
        "PASSWORD_MIN_LENGTH",
        "KEYCHAIN",
        "SECRETARY",
        "COMPASS",
        "BYPASS_CACHE",
        "GIT_ASKPASS",
        "SSH_ASKPASS",
        "SALT_MASTER",
        "MONKEY",
        "AWS_REGION",
        "AWS_PROFILE",
        "GIT_COMMIT",
        "BUILD_ID",
        "AUTH0_DOMAIN",
        "AUTH0_CLIENT_ID",
        "CACHE_KEY",
        "AUTH_USER_MODEL",
        "AUTH_PROVIDER",
        "BASIC_AUTH_USER",
        "SORT_KEY",
        "KEY_ID",
        "KEY_PREFIX",
    ],
)
def test_names_of_other_settings(name):
    assert not _secrets.from_setting(name, "q7Rk2mZp9XwL4tBv8NcD")


# Made-up people, and the numbers that card firms and phone authorities publish for tests
PERSONAL = {  # made-up people, and the numbers that card firms and phone authorities publish for tests
    "EMAIL": ["jane.doe@example.org", "j+tag@mail.example.co.uk", "o'brien@example.org", "jürgen@example.de", "a_b@sub.example.io", "JANE@EXAMPLE.ORG", "jane@müller-example.de"],
    "CARD": [
        "4242424242424242",
        "4242 4242 4242 4242",
        "4242-4242-4242-4242",
        "378282246310005",
        "3782 822463 10005",
        "6011111111111117",
        "5555555555554444",
        "2223003122003222",
        "30569309025904",
        "6304000000000000",
    ],
    "PHONE": [
        "+1 415 555 0132",
        "+14155550132",
        "(415) 555-0132",
        "415-555-0132",
        "415.555.0132",
        "+1 (415) 555-0132",
        "1-415-555-0132",
        "+44 20 7946 0958",
        "+44 (0)20 7946 0958",
        "+91 98765 43210",
        "+91-9876543210",
        "+33 6 12 34 56 78",
        "+49 30 123456",
        "+86 138 0013 8000",
        "(020) 7946 0958",
        "+55 11 91234-5678",
    ],
    "IBAN": ["DE89370400440532013000", "DE89 3704 0044 0532 0130 00", "GB29 NWBK 6016 1331 9268 19", "FR1420041010050500013M02606", "NL91ABNA0417164300"],
    "ID_NUMBER": ["123-45-6789", "078-05-1120", "2341 2341 2346", "2341-2341-2346", "ABCPE1234F", "AB 12 34 56 C", "AB123456C"],
}
NOT_PERSONAL = [
    "user@localhost",
    "npm i react@18.2.0",
    "git@github.com:a/b",
    "@types/node@20.1.0",
    "2025-12-25",
    "2025-12-25 08:00:01.123",
    "10.0.0.1",
    "192.168.100.200",
    "1.2.3-4567",
    "1234-5678-9012-3456",
    "0.1234567890123",
    "1735113600000",
    "1735113600",
    "3.14159265358979",
    "id 4111111111111112",
    "v2025.12.25-1",
    "555-0132",
    "123-456-789",
    "2341 2341 2345",
    "GB00 ABCD 0000 0000",
    "ABCDE1234",
    "FE80::1",
    "12-34-5678",
    "000-12-3456",
    "+1000000",
    "a+b@c",
    "logo@2x.png",
    "icon@3x.webp",
    "1-2-3",
    "100.200.3000",
    "987654321012",
    "1,234,567,890",
    "+2025-12-25",
    "x = 415 - 555 - 0132",
    "sha 4242424242424242abcdef",
    "AB123456Z",
    "lodash@4.17.21",
    "8080:8080",
    "-122.4194155, 37.7749295",
    "+37.7749295,-122.4194",
    "ISBN 978-3-16-148410-0",
    "13:30-14:45",
    "ABCDE1234F",
    "GB29 NWBK 6016 1331 9268 18",
    "123-00-6789",
    "666-12-1234",
    "call 12 functions",
    "phone 12.4.1",
    "cell 1234",
    "call on 2025-12-25",
]


@pytest.mark.parametrize(("kind", "value"), [(kind, value) for kind, values in PERSONAL.items() for value in values])
def test_personal_details(kind, value):
    for text in ("{}", "call {} now", '"{}"', "x:{},", "<{}>", "{}."):
        assert (kind, value) in list(_secrets.personal(text.format(value)))


@pytest.mark.parametrize("text", ["phone: {}", '"mobile": "{}"', "call me at {} today", "WhatsApp {}"])
def test_a_phone_number_that_is_called_one(text):
    for number in ("9876543210", "98765 43210", "415 555 0132", "0044 20 7946 0958"):
        assert ("PHONE", number) in list(_secrets.personal(text.format(number)))


@pytest.mark.parametrize("value", NOT_PERSONAL)
def test_other_numbers_are_not_personal(value):
    assert list(_secrets.personal(f"see {value} here")) == []


def test_personal_details_reach_no_model():
    sealedkeys.start(personal=True, quiet=True)
    assert content("pay GB29 NWBK 6016 1331 9268 19, SSN 078-05-1120", sealedkeys._kept) == "pay [hidden:IBAN], SSN [hidden:ID_NUMBER]"


def packed(text, width=0, encoding="utf-8"):
    letters = base64.b64encode(text.encode(encoding)).decode()
    return "\n".join(letters[i : i + width] for i in range(0, len(letters), width)) if width else letters


def readable(text):
    """All that can be read in the base64 in a text, also when it is broken into lines."""
    out = ""
    for piece in re.findall(r"[A-Za-z0-9+/]{8,}", re.sub(r"[\r\n]", "", text)):
        for start in range(4):
            letters = piece[start:][: (len(piece) - start) // 4 * 4]
            out += base64.b64decode(letters).replace(b"\0", b"").decode("latin-1") + "|"
    return out


@pytest.mark.parametrize("known", [False, True])
@pytest.mark.parametrize("width", [0, 55, 59, 60, 64, 76, 77, 79])
def test_secrets_in_base64_are_hidden(known, width, monkeypatch):
    password, token = "Hq7Wz3Kd9PnTx4Rv", "ghp_" + r(36)
    if known:
        monkeypatch.setenv("DB_PASSWORD", password)
        monkeypatch.setenv("GITHUB_TOKEN", token)
    sealedkeys.start(quiet=True)
    for lead in ("", "x", "xx"):
        settings = f"{lead}# settings\nDB_PASSWORD={password}\nGITHUB_TOKEN={token}\nDATABASE_URL=postgres://app:{password}@db.internal:5432/app\n"
        out = sealedkeys.scrub(f"$ base64 .env\n{packed(settings, width)}\n$ ls")
        assert "[hidden:" in out
        assert out.startswith("$ base64 .env\n")
        assert out.endswith("\n$ ls")
        assert password[4:12] not in readable(out)
        assert token[8:18] not in readable(out)


def test_other_base64_with_a_secret():
    token = "ghp_" + r(36)
    sealedkeys.start(quiet=True)
    assert sealedkeys.scrub("powershell -EncodedCommand " + packed(f"$env:GITHUB_TOKEN='{token}'; ./deploy.ps1", encoding="utf-16-le")).startswith(
        "powershell -EncodedCommand [hidden:"
    )
    kubernetes = sealedkeys.scrub("kind: Secret\ndata:\n  settings: " + packed(f"postgres://app:{r(16)}@db.internal/app"))
    assert "app:[hidden" not in kubernetes
    assert re.fullmatch(r"kind: Secret\ndata:\n  settings: \w+\[hidden:FOUND_PASSWORD\]\w+=*", kubernetes)


def test_base64_without_a_secret_stays():
    sealedkeys.start(quiet=True)
    for text in (
        packed("An ordinary letter to a customer, with nothing in it.\n" * 5),
        packed("An ordinary letter to a customer.\n" * 9, 76),
        base64.b64encode(random.Random(1).randbytes(900)).decode(),
    ):
        assert sealedkeys.scrub(text) == text


def left(value, text):
    """How long the longest piece of a value is that can still be read in a text."""
    return max(n for n in range(len(value) + 1) for i in range(len(value) - n + 1) if value[i : i + n] in text)


NAMES = {"GITHUB_TOKEN": "ghp_" + r(36), "ANTHROPIC_API_KEY": "sk-ant-api03-" + r(93, U) + "AA", "APP_SECRET": "x7" + r(24), "AWS_SECRET_ACCESS_KEY": "q4" + r(38, AN + "/+")}
CUTS = ["The log says: {name}={begin}", "{begin}... [truncated]", 'it was "{begin}…"', "{end}\nand the rest of the log", "{end}"]


@pytest.mark.parametrize("cut", CUTS)
@pytest.mark.parametrize("name", NAMES)
def test_a_known_key_that_is_cut_off_is_hidden(name, cut, monkeypatch):
    monkeypatch.setenv(name, NAMES[name])
    for share in (0.6, 0.8, 0.95):
        size = int(len(NAMES[name]) * share)
        text = cut.format(name=name, begin=NAMES[name][:size], end=NAMES[name][-size:])
        body = json.dumps({"model": "m", "messages": [{"role": "user", "content": text}]}).encode()
        out = json.loads(_guard.Guard(quiet=True).outgoing(AI, [], body).body)["messages"][0]["content"]
        assert f"[hidden:{name}]" in out
        assert left(NAMES[name], out) < 6
        assert out.replace(f"[hidden:{name}]", "") == cut.format(name=name, begin="", end="")


@pytest.mark.parametrize("prefix", ["ghp_", "sk-ant-api03-", "sk-proj-", "gsk_", "hf_", "AIza", "xoxb-", "npm_"])
@pytest.mark.parametrize("after", ["", "...", "… and more", " [truncated]", "\n[120 more lines]"])
def test_an_unknown_key_that_is_cut_off_is_hidden(prefix, after):
    text, hits = guard().scrub(f"it says {prefix}x7{r(17)}{after}")
    assert hits
    assert re.sub(r"\[hidden:\w+\]", "", text) == f"it says {after}"


@pytest.mark.parametrize(
    "text", ["see hf_hub_download", "the name is npm_config_registry...", "sk-ant-api03-", "sk-proj-your-key-here...", "ghp_xxxxxxxxxxxxxxxxxxxx…", "call re_match_all_groups2 [1]"]
)
def test_names_that_look_like_a_cut_off_key_stay(text):
    assert guard().scrub(text) == (text, [])


def test_a_key_that_is_shown_in_part_on_purpose_stays(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", NAMES["GITHUB_TOKEN"])
    text = f"using {NAMES['GITHUB_TOKEN'][:8]}...{NAMES['GITHUB_TOKEN'][-4:]}"
    assert guard().scrub(text) == (text, [])


def test_two_keys_that_begin_the_same_are_not_mixed_up(monkeypatch):
    monkeypatch.setenv("A_TOKEN", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIx" + r(8) + "." + r(43))
    assert guard().scrub("a JWT begins with eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIx") == ("a JWT begins with eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIx", [])
    short = "x7" + r(24)
    long = short + r(10)
    for known in ({"A_KEY": short, "B_KEY": long}, {"B_KEY": long, "A_KEY": short}):
        for name in ("A_KEY", "B_KEY"):
            monkeypatch.delenv(name, raising=False)
        for name, value in known.items():
            monkeypatch.setenv(name, value)
        new = guard()
        new.refresh()
        assert new.scrub(f"{short} {long} {long}{short}")[0] == "[hidden:A_KEY] [hidden:B_KEY] [hidden:B_KEY][hidden:A_KEY]"
    monkeypatch.delenv("B_KEY")
    new = guard()
    new.refresh()
    assert new.scrub(f"B_KEY={long}")[0] == "B_KEY=[hidden:FOUND_B_KEY]"


@pytest.mark.parametrize("part", [slice(0, 500), slice(-500, None), slice(0, 120)])
@pytest.mark.parametrize("escaped", [False, True])
def test_a_private_key_file_that_is_cut_off_is_hidden(part, escaped):
    file = "-----BEGIN PRIVATE KEY-----\n" + "\n".join(r(64, AN + "+/") for _ in range(12)) + "\n-----END PRIVATE KEY-----"
    file = file.replace("\n", "\\n") if escaped else file
    out = guard().scrub(f"$ cat key.pem\n{file[part]}\n$ ls -la\ntotal 5")[0]
    assert left(file, out) < 9
    assert out.startswith("$ cat key.pem\n")
    assert out.endswith("\n$ ls -la\ntotal 5")


def test_a_text_about_private_keys_stays():
    text = "The file starts with -----BEGIN PRIVATE KEY----- and ends with -----END PRIVATE KEY-----. Keep it safe.\n" * 3
    assert guard().scrub(text) == (text, [])


SESSION = "IQoJb3JpZ2luX2Vj" + r(300, AN + "/+") + "="


@pytest.mark.parametrize(
    ("text", "value"),
    [
        (f"it is {SESSION} ok", SESSION),
        (f"x-amz-security-token: {SESSION}", SESSION),
        (f"export AWS_SESSION_TOKEN={SESSION}", SESSION),
        ("the id is ASIA" + (asia := r(16, UN)), "ASIA" + asia),
        (f"Ocp-Apim-Subscription-Key: {(azure := h(32))}", azure),
        (json.dumps({"ocp-apim-subscription-key": azure}), azure),
        (f"curl -H 'x-functions-key: {(function := 'x7' + r(50))}==' https://app.test", function),
    ],
)
def test_more_logins_for_amazon_and_azure(text, value):
    assert left(value, guard().scrub(text)[0]) < 6


def test_the_signed_links_of_the_program_itself_still_work(monkeypatch):
    monkeypatch.setenv("AWS_SESSION_TOKEN", SESSION)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "ASIA" + r(16, UN))
    link = f"X-Amz-Credential={os.environ['AWS_ACCESS_KEY_ID']}%2F20261225&X-Amz-Security-Token={quote(SESSION, safe='')}&X-Amz-Signature={h(64)}"
    assert guard().outgoing("https://photos.s3.eu-west-1.amazonaws.com/a.png?" + link, [], None) is None
    assert "hidden" in guard().outgoing("https://photos.example/a.png?" + link, [], None).url


@pytest.mark.parametrize("depth", [500, 900, 5_000, 100_000])
def test_lists_in_lists_do_not_stop_a_program(depth):
    key = "ghp_" + r(36)
    for text in ("[" * depth, "[" * depth + f'"{key}"' + "]" * depth, '{"a":' * depth + f'"{key}"' + "}" * depth):
        assert key not in content(text)
        assert key not in guard().scrub(text)[0]
