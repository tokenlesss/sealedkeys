"""Passwords in settings files, code and tables. Every one is made up."""

import json
import random
import re
import string
import time

import pytest

from sealedkeys import _guard

R = random.Random(11)


def r(n):
    return "".join(R.choice(string.ascii_letters + string.digits) for _ in range(n))


def guard():
    return _guard.Guard(quiet=True)


FILES = {
    ".npmrc": "registry=https://registry.npmjs.org/\n//registry.npmjs.org/:_authToken=HERE\n",
    ".yarnrc.yml": 'npmAuthToken: "HERE"\n',
    ".pypirc": "[pypi]\nusername = __token__\npassword = HERE\n",
    ".netrc": "machine api.example.com\n  login me\n  password HERE\n",
    "pip.conf": "[global]\nindex-url = https://me:HERE@pypi.example/simple\n",
    "terraform.tfvars": 'db_password = "HERE"\nregion = "us-east-1"\n',
    "terraform variable": 'variable "db_password" {\n  type    = string\n  default = "HERE"\n}\n',
    "tfstate": '{\n  "resources": [\n    {\n      "instances": [\n        {\n          "attributes": {\n            "master_password": "HERE",\n            "username": "a"\n          }\n        }\n      ]\n    }\n  ]\n}',
    "terraform.rc": 'credentials "app.terraform.io" {\n  token = "HERE"\n}\n',
    "application.properties": "spring.datasource.username=app\nspring.datasource.password=HERE\n",
    "application.yml": "spring:\n  datasource:\n    username: app\n    password: HERE\n",
    "appsettings.json": '{\n  "ConnectionStrings": {\n    "Default": "Server=db;Database=x;User Id=sa;Password=HERE;Encrypt=true"\n  }\n}',
    "web.config": '<add name="x" connectionString="Data Source=db;User ID=sa;Password=HERE" />',
    "web.config pwd": '<add name="x" connectionString="Server=db;Uid=sa;Pwd=HERE;" />',
    "settings.py": "DATABASES = {'default': {'ENGINE': 'x', 'USER': 'app', 'PASSWORD': 'HERE'}}",
    "database.yml": "production:\n  username: app\n  password: HERE\n",
    "wp-config.php": "define( 'DB_PASSWORD', 'HERE' );",
    "config.php": "$config['db_password'] = 'HERE';",
    "php array": "'password' => 'HERE',",
    "php env()": "'password' => env('DB_PASSWORD', 'HERE'),",
    "os.environ.get": 'password = os.environ.get("DB_PASSWORD", "HERE")',
    "os.getenv": "password = os.getenv('DB_PASSWORD', 'HERE')",
    "process.env ||": "password: process.env.DB_PASSWORD || 'HERE'",
    "process.env ??": 'const apiKey = process.env.API_KEY ?? "HERE";',
    "compose env map": "environment:\n  POSTGRES_PASSWORD: HERE\n",
    "compose env list": "environment:\n  - POSTGRES_PASSWORD=HERE\n",
    "compose default": "environment:\n  POSTGRES_PASSWORD: ${DB_PASSWORD:-HERE}\n",
    "shell default": 'export DB_PASSWORD="${DB_PASSWORD:-HERE}"\n',
    "k8s env": "env:\n  - name: DB_PASSWORD\n    value: HERE\n",
    "k8s env quoted": 'env:\n  - name: DB_PASSWORD\n    value: "HERE"\n',
    "k8s env json": '{"env": [{"name": "DB_PASSWORD", "value": "HERE"}]}',
    "ecs env pretty": '{\n  "environment": [\n    {\n      "name": "DB_PASSWORD",\n      "value": "HERE"\n    }\n  ]\n}',
    "k8s stringData": "kind: Secret\nstringData:\n  password: HERE\n",
    "key/value json": '{\n  "key": "API_TOKEN",\n  "value": "HERE"\n}',
    "Key/Value aws": '[\n  {\n    "ParameterKey": "DBPassword",\n    "ParameterValue": "HERE"\n  }\n]',
    "SecretString": '{\n  "Name": "x",\n  "SecretString": "{\\"username\\": \\"a\\", \\"password\\": \\"HERE\\"}"\n}',
    "SecretString plain": '{\n  "Name": "x",\n  "SecretString": "HERE"\n}',
    "ssm": '{\n  "Parameter": {\n    "Name": "/app/db_password",\n    "Type": "SecureString",\n    "Value": "HERE"\n  }\n}',
    "rclone.conf": "[x]\ntype = sftp\nuser = me\npass = HERE\n",
    "my.cnf": "[client]\nuser=root\npassword=HERE\n",
    "redis.conf": "requirepass HERE\n",
    "ansible": "db1 ansible_user=me ansible_password=HERE\n",
    "ansible become": "ansible_become_pass: HERE\n",
    "maven settings": "<server><id>x</id><username>me</username><password>HERE</password></server>",
    "gradle.properties": "signing.password=HERE\nmavenPassword=HERE\n",
    "tomcat-users": '<user username="admin" password="HERE" roles="manager"/>',
    "context.xml": '<Resource name="jdbc/x" username="a" password="HERE" url="x"/>',
    "toml": '[db]\npassword = "HERE"\n',
    "ini token": "[x]\ntoken = HERE\n",
    "git-credentials": "https://me:HERE@github.com\n",
    "gh hosts.yml": "github.com:\n    user: me\n    oauth_token: HERE\n",
    "kubeconfig token": "users:\n- name: x\n  user:\n    token: HERE\n",
    "wpa_supplicant": 'network={\n  ssid="x"\n  psk="HERE"\n}\n',
    "csv": "username,password\nme,HERE\n",
    "markdown": "- **Password:** `HERE`\n",
    "markdown 2": "**Password**: HERE\n",
    "markdown table": "| User | Password |\n| --- | --- |\n| me | HERE |\n",
    "rst": ":password: HERE\n",
    "js object": "const db = { user: 'app', password: 'HERE' }",
    "python kwargs": 'psycopg2.connect(host="db", user="app", password="HERE")',
    "python arg": 'client.login("me", "HERE")',
    "basic auth tuple": 'requests.get(url, auth=("me", "HERE"))',
    "HTTPBasicAuth": 'HTTPBasicAuth("me", "HERE")',
    "go": 'password := "HERE"',
    "rust": 'let api_key: &str = "HERE";',
    "java": 'private static final String DB_PASSWORD = "HERE";',
    "java getConnection": 'DriverManager.getConnection("jdbc:mysql://db/x", "root", "HERE");',
    "c#": 'new NetworkCredential("me", "HERE")',
    "kotlin": 'val apiKey: String = "HERE"',
    "swift": 'let apiKey = "HERE"',
    "ruby": "password: 'HERE'",
    "setPassword": 'ds.setPassword("HERE");',
    "jdbc url": "jdbc:postgresql://db/x?user=app&password=HERE",
    "odbc": "Driver={SQL Server};Server=db;UID=sa;PWD=HERE",
    "amqp": "amqps://me:HERE@mq.example/x",
    "mongodb+srv": "MONGO=mongodb+srv://me:HERE@c0.example.net/x",
    "redis no user": "REDIS_URL=redis://:HERE@cache:6379/0",
    "smtp": "SMTP_USER=x\nSMTP_PASS=HERE\n",
    "mail": "MAIL_PASSWORD=HERE",
    "env lower": "db_pass=HERE",
    "proxy": "HTTPS_PROXY=http://me:HERE@proxy:3128",
    "http log": "> x-api-key: HERE",
    "cisco": "username admin password 0 HERE\nenable secret 0 HERE",
    "ssh sshpass": "sshpass -p 'HERE' ssh me@x",
    "dotenv spaces": "API_SECRET = HERE",
    "dotenv comment": "# old: DB_PASSWORD=HERE",
    "xml plist": "<key>API_TOKEN</key>\n<string>HERE</string>",
    "properties colon": "db.password: HERE",
    "sql insert": "INSERT INTO users (name, password) VALUES ('me', 'HERE');",
    "stack trace": "OperationalError: connection to db failed: user=app password=HERE host=db",
    "json camel": '{"clientSecret": "HERE", "clientId": "x"}',
    "postman": '{\n "auth": {\n  "type": "bearer",\n  "bearer": [\n   {\n    "key": "token",\n    "value": "HERE",\n    "type": "string"\n   }\n  ]\n }\n}',
    "har header bearer": '{\n "headers": [\n  {\n   "name": "Authorization",\n   "value": "Bearer HERE"\n  }\n ]\n}',
    "openvpn": "<auth-user-pass>\nme\nHERE\n</auth-user-pass>",
    "har header api": '{\n "headers": [\n  {\n   "name": "X-Api-Key",\n   "value": "HERE"\n  }\n ]\n}',
}


@pytest.mark.parametrize("name", FILES)
def test_a_password_in_a_file(name):
    for value in ("Tq8" + r(6) + "x2", r(9) + "7x" + r(12)):
        text = FILES[name].replace("HERE", value)
        assert re.sub(r"\[hidden:\w+\]", "HERE", guard().scrub(text)[0]) == FILES[name]
        body = json.dumps({"model": "m", "messages": [{"role": "tool", "content": text}]}).encode()
        change = guard().outgoing("https://api.openai.com/v1/chat/completions", [], body)
        assert change and re.sub(r"\[hidden:\w+\]", "HERE", json.loads(change.body)["messages"][0]["content"]) == FILES[name]


def test_a_name_and_a_value_that_are_apart_in_data():
    value = "Tq8" + r(6) + "x2"
    for data in (
        {"name": "DB_PASSWORD", "value": value},
        {"ParameterKey": "DBPassword", "ParameterValue": value},
        {"Name": "/app/db_password", "Type": "SecureString", "Value": value},
    ):
        body = {"model": "m", "messages": [{"role": "assistant", "content": [{"type": "tool_use", "id": "a", "name": "t", "input": {"env": [data]}}]}]}
        change = guard().outgoing("https://api.anthropic.com/v1/messages", [], json.dumps(body).encode())
        assert change and value not in change.body.decode()


def h(n):
    return "".join(R.choice(string.ascii_letters + string.digits + "./") for _ in range(n))


HASHES = [
    f"$2b$12${h(53)}",
    f"$apr1${h(8)}${h(22)}",
    f"$1${h(8)}${h(22)}",
    f"$5${h(16)}${h(43)}",
    f"$6$rounds=656000${h(16)}${h(86)}",
    f"$y$j9T${h(22)}${h(43)}",
    f"$$2y$$05$${h(53)}",
    f"$argon2id$v=19$m=65536,t=3,p=4${r(22)}${r(43)}",
    f"pbkdf2_sha256$600000${r(22)}${r(43)}=",
    f"scrypt:32768:8:1${r(16)}${r(128)}",
    f"SCRAM-SHA-256$4096:{r(22)}==${r(43)}=:{r(43)}=",
]


@pytest.mark.parametrize("stored", HASHES)
def test_a_stored_password(stored):
    for text in ("me:{}\n", "root:{}:19700:0:99999:7:::\n", "| 1 | me | {} |", "INSERT INTO users VALUES (1, 'me', '{}', 't');", '{{"password_hash": "{}"}}'):
        out = guard().scrub(text.format(stored))[0]
        assert re.fullmatch(re.escape(text.format("HERE")).replace("HERE", r"\[hidden:\w+\]"), out), out


def test_every_row_of_a_table():
    rows = [(f"site{n}", f"me{n}", r(4) + "-" + str(n) + r(6)) for n in range(40)]
    for between, line in ((",", ""), ("\t", ""), (" | ", "------+------+------\n"), (";", "")):
        text = between.join(("name", "username", "password")) + "\n" + line + "".join(between.join(row) + "\n" for row in rows)
        out = guard().scrub(text + "\nand the end")[0]
        assert not any(row[2] in out for row in rows)
        assert all(row[0] in out and row[1] in out for row in rows) and out.endswith("and the end")
    values = ", ".join(f"({n}, '{row[1]}', '{row[2]}')" for n, row in enumerate(rows))
    out = guard().scrub(f"INSERT INTO `users` (`id`, `name`, `password`) VALUES {values};")[0]
    assert not any(row[2] in out for row in rows) and all(row[1] in out for row in rows)


@pytest.mark.parametrize(
    "text",
    [
        "- name: DB_PASSWORD\n  valueFrom:\n    secretKeyRef:\n      name: db-secret1\n      key: password1\n- name: BUILD\n  value: a1b2c3d4e5\n",
        '{"name": "BUILD_ID", "value": "a1b2c3d4e5f6"}',
        '{"key": "token_count1", "value": "1234567890ab"}',
        '{"name": "password", "type": "string", "value": "string"}',
        "name,password_hint,age\nme,my first cat2,31\n",
        "| Option | Token | Default |\n| --- | --- | --- |\n| a | max_tokens2 | 4096 |\n",
        "username, password, token\nare the three fields2, and nothing else1, ok3\n",
        'variable "db_password" {\n  type      = string\n  sensitive = true\n}\n\nvariable "size" {\n  default = "db.t3.micro2"\n}\n',
        "INSERT INTO users (id, name) VALUES (1, 'a1b2c3d4e5');",
        'form.setPassword("");',
        "user.set_password(form.password1)",
        'validate_password("short1")',
        'client.login("me", os.environ["PASSWORD1"])',
        "auth=(user1, password1)",
        "const token = options.token ?? getToken2();",
        "let token: Option<&str> = None;",
        "**Token:** none yet",
        "_odchpass:*:209:_teamsserver,_www2",
        "relay://relays.example.com:22067?id=abc7...",
        "The price is $1$ and $5$ or $6$",
        "awk '{print $1$2$5}' a",
        "echo $1$HOME/src/a/very/long/path/to/some1",
        "$5$total_amount_of_all_the_items_in_the_cart",
        "login: page / section2page",
        "user input / output2json",
        "The account 12 / 2025-12-25",
        "net use Z: \\\\files\\shop1 * /user:me",
        "https://react-datepicker-with-time@unpkg.example/a1",
        "<auth-user-pass>\n</auth-user-pass>",
        "<key>CFBundleVersion</key>\n<string>a1b2c3d4e5</string>",
    ],
)
def test_what_only_looks_like_one_stays(text):
    assert guard().scrub(text)[0] == text


def test_no_text_makes_it_slow():
    pieces = [
        "a,password\n",
        "password,",
        '"name": "token", ',
        "- name: token\n  value: ",
        "insert into x (password) values ('a'),",
        "docker login -p ",
        "password  ",
        '\\"',
        "\\",
        " ",
        "echo a|",
        "('a',",
    ]
    started = time.process_time()
    for piece in pieces:
        for start in ("", 'password="', "curl -u a", '{"name": "token", "value": "'):
            guard().scrub(start + piece * (50_000 // len(piece)))
    assert time.process_time() - started < 60  # one second for each, and one that gets slow takes a minute by itself
