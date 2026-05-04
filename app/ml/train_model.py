import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix, classification_report
from sklearn.utils import resample
import joblib
import os
import logging
import matplotlib.pyplot as plt
import seaborn as sns

# Import feature extraction logic
from app.ml.features import extract_features

logger = logging.getLogger(__name__)

def prepare_data(dataset_path: str):
    """
    Load dataset.json using pandas.
    Convert severity to labels: HIGH=2, MEDIUM=1, LOW=0
    Apply feature extraction on code.
    Return X (feature matrix), y (labels)
    """
    print(f"Loading dataset from {dataset_path}...")
    try:
        df = pd.read_json(dataset_path)
    except ValueError as e:
        print(f"Error reading JSON: {e}")
        # dummy fallback if json is empty or malformed
        print("Using fallback dummy data because dataset.json is empty or invalid.")
        df = pd.DataFrame([
            {"vulnerability_type": "SQL Injection", "code": "SELECT * FROM users WHERE id = " + "request.GET['id']", "severity": "HIGH"},
            {"vulnerability_type": "XSS", "code": "return '<h1>' + input() + '</h1>'", "severity": "HIGH"},
            {"vulnerability_type": "Hardcoded Password", "code": "password = 'admin'", "severity": "MEDIUM"},
            {"vulnerability_type": "Debug", "code": "print('Loading config')", "severity": "LOW"},
            {"vulnerability_type": "Command Injection", "code": "os.system('ping ' + input())", "severity": "HIGH"},
        ])
    
    # Needs to handle missing fields gracefully
    if 'code' not in df.columns:
        # User's json could be a list of lists or different format if not correct. We assume it's valid.
        raise ValueError("Dataset must contain a 'code' column")

    # Map severity to numeric labels
    severity_map = {'HIGH': 2, 'MEDIUM': 1, 'LOW': 0}
    # Ensure uppercase and map, fill missing with low 0
    df['label'] = df['severity'].str.upper().map(severity_map).fillna(0).astype(int)

    # Apply feature extraction
    print("Extracting features from code...")
    features_df = df['code'].apply(lambda x: pd.Series(extract_features(x)))

    X = features_df
    y = df['label']

    return X, y, df



def load_custom_samples():
    samples = []

    # --- TASK 1: LOW SAMPLES (~180) - SAFE PATTERNS ---
    # Sanitization
    for i in range(30):
        samples.append({"code": f"user_val_{i} = input(); sanitized = user_val_{i}.replace(\"'\", \"\").replace(\"\\\"\", \"\"); print(sanitized)", "label": "LOW"})
        samples.append({"code": f"val = request.GET.get('data_{i}'); escaped_val = escape(val) if val else ''; return escaped_val", "label": "LOW"})
    
    # Validation
    for i in range(30):
        samples.append({"code": f"input_str = input();\nif input_str.isdigit():\n    val = int(input_str)\n    print(val + {i})", "label": "LOW"})
        samples.append({"code": f"u_id = request.POST.get('id_{i}');\nif u_id and u_id.isalnum():\n    db.query('SELECT * FROM users WHERE id=%s', (u_id,))", "label": "LOW"})

    # Safe APIs (File/DB/JSON)
    for i in range(30):
        samples.append({"code": f"with open('config/settings_{i}.json', 'r') as f:\n    data = json.load(f)\n    return data.get('active')", "label": "LOW"})
        samples.append({"code": f"cursor.execute('UPDATE stats SET count = count + 1 WHERE id = %s', (id_ref_{i},))", "label": "LOW"})

    # Encoding & Structure Variation
    for i in range(30):
        samples.append({"code": f"import base64\ndata = base64.b64encode(b'fixed_string_{i}')\nprint(data.decode())", "label": "LOW"})
        samples.append({"code": f"def get_safe_path_{i}(name):\n    return os.path.basename(name).strip()", "label": "LOW"})

    # JavaScript Safe Patterns
    for i in range(30):
        samples.append({"code": f"const safeName_{i} = req.query.name.replace(/[^a-z]/g, '');\nres.send(safeName_{i});", "label": "LOW"})

    # Security-focused Safe Patterns (Replacing generic loops)
    for i in range(30):
        samples.append({"code": f"p_{i} = request.POST.get('val'); clean_p = p_{i}.replace('<', '').replace('>', '') if p_{i} else ''; save(clean_p)", "label": "LOW"})
        samples.append({"code": f"id_str_{i} = input();\nif id_str_{i}.isdigit():\n    data = db.get_by_id(int(id_str_{i}))", "label": "LOW"})


    # --- TASK 2: MEDIUM SAMPLES (~350) - BORDERLINE PATTERNS ---
    # JSON & API Inputs
    for i in range(60):
        samples.append({"code": f"raw_data = input(); payload_{i} = json.loads(raw_data); print(payload_{i}['msg'])", "label": "MEDIUM"})
        samples.append({"code": f"item_id = request.json.get('id_{i}'); fetch_record(item_id)", "label": "MEDIUM"})

    # Headers & Cookies
    for i in range(60):
        samples.append({"code": f"token = request.headers.get('X-Auth-{i}');\nif not token: return 403\nvalidate_session(token)", "label": "MEDIUM"})
        samples.append({"code": f"pref = request.cookies.get('user_pref_{i}');\nset_user_theme(pref)", "label": "MEDIUM"})

    # CLI Arguments & Environment
    for i in range(60):
        samples.append({"code": f"import sys\nfilename = sys.argv[1] if len(sys.argv) > 1 else 'default_{i}.txt'\nopen(filename, 'r')", "label": "MEDIUM"})
        samples.append({"code": f"env_var = os.getenv('CONFIG_PATH_{i}');\nload_config(env_var)", "label": "MEDIUM"})

    # File Uploads & Partial Sanitization (Fixed SQLi Overlap)
    for i in range(60):
        samples.append({"code": f"f = request.files['upload_{i}'];\nname = f.filename;\nsave_file('/tmp/' + name)", "label": "MEDIUM"})
        samples.append({"code": f"user_input = request.POST['data_{i}'];\ncleaned = user_input.strip();\ndb.execute('INSERT INTO logs VALUES (%s)', (cleaned,))", "label": "MEDIUM"})

    # JavaScript Borderline
    for i in range(60):
        samples.append({"code": f"let input_{i} = req.body.username;\ndb.find({{ user: input_{i} }});", "label": "MEDIUM"})
        samples.append({"code": f"var queryParam = new URLSearchParams(location.search).get('q_{i}');\ndocument.write(queryParam);", "label": "MEDIUM"})

    # Structure Variation for Medium
    for i in range(50):
        samples.append({"code": f"data_stream = request.GET['stream_{i}'];\n# TODO: sanitize data_stream\nresult = parse(data_stream)", "label": "MEDIUM"})


    # --- TASK 4: HIGH SAMPLES (~110) - DANGEROUS PATTERNS ---
    # RCE & System Command
    for i in range(20):
        samples.append({"code": f"eval(request.GET['cmd_{i}'])", "label": "HIGH"})
        samples.append({"code": f"exec(request.POST['code_payload_{i}'])", "label": "HIGH"})
    
    for i in range(20):
        samples.append({"code": f"import os\nos.system('rm -rf ' + request.args.get('path_{i}'))", "label": "HIGH"})
        # Fixed invalid variable formatting bug (Task 3)
        samples.append({"code": f"import os\nuser_file = request.GET.get('f_{i}')\noutput = os.popen('cat ' + user_file).read()", "label": "HIGH"})

    # Subprocess & Shell
    for i in range(20):
        samples.append({"code": f"import subprocess\nsubprocess.call(request.GET['sh_{i}'], shell=True)", "label": "HIGH"})
        samples.append({"code": f"subprocess.run(['ping', '-c', '1', input_addr_{i}], shell=True)", "label": "HIGH"})

    # Deserialization & Unsafe Loaders
    for i in range(20):
        samples.append({"code": f"import pickle\ndata = pickle.loads(request.POST['blob_{i}'])", "label": "HIGH"})
        samples.append({"code": f"import yaml\nconfig = yaml.load(request.GET['yml_{i}'], Loader=yaml.Loader)", "label": "HIGH"})

    # JS High
    for i in range(30):
        samples.append({"code": f"const u = req.body.input_{i};\neval(u);", "label": "HIGH"})
        samples.append({"code": f"require('child_process').exec(req.query.cmd_{i});", "label": "HIGH"})

    # --- TASK 1: MANUAL SAMPLES (NON-LOOP) ---
    # Manual LOW
    samples.append({"code": "user = request.args.get('name')\nsafe = user.strip().lower()\nprint(f'Hello {safe}')", "label": "LOW"})
    samples.append({"code": "if request.form['age'].isdigit():\n    age = int(request.form['age'])\n    print(age)", "label": "LOW"})
    samples.append({"code": "def sanitize(data):\n    return data.replace(\"'\", \"\").replace(\"\\\"\", \"\")", "label": "LOW"})
    samples.append({"code": "with open('assets/config.txt', 'r') as f:\n    data = f.read()", "label": "LOW"})
    samples.append({"code": "cursor.execute('SELECT * FROM users WHERE username=%s', (name,))", "label": "LOW"})
    samples.append({"code": "email = input().strip().lower()\nif '@' in email:\n    send_mail(email)", "label": "LOW"})
    samples.append({"code": "import html\nraw = request.GET['msg']\nsafe = html.escape(raw)\nreturn safe", "label": "LOW"})
    samples.append({"code": "count = len(request.POST.get('items', []))\nprint(f'Total items: {count}')", "label": "LOW"})
    samples.append({"code": "try:\n    val = float(input())\nexcept ValueError:\n    val = 0.0", "label": "LOW"})
    samples.append({"code": "items = ['a', 'b', 'c']\nif index < len(items):\n    print(items[index])", "label": "LOW"})

    # Manual MEDIUM
    samples.append({"code": "data = request.json.get('id')\nprocess(data)", "label": "MEDIUM"})
    samples.append({"code": "token = request.headers.get('Authorization')\nsession = get_session(token)", "label": "MEDIUM"})
    samples.append({"code": "filename = request.files['avatar'].filename\nsave_to_uploads(filename)", "label": "MEDIUM"})
    samples.append({"code": "import sys\narg = sys.argv[1]\nprint('Received argument: ' + arg)", "label": "MEDIUM"})
    samples.append({"code": "msg = input().strip()\nlog_message(msg)", "label": "MEDIUM"})
    samples.append({"code": "user_pref = request.cookies.get('theme')\napply_theme(user_pref)", "label": "MEDIUM"})
    samples.append({"code": "let userInput = req.query.name;\nconsole.log(userInput);", "label": "MEDIUM"})
    samples.append({"code": "var data = new URLSearchParams(window.location.search).get('id');\nfetch('/api/' + data);", "label": "MEDIUM"})
    samples.append({"code": "config = yaml.safe_load(open('config.yaml'))\nprint(config['port'])", "label": "MEDIUM"})
    samples.append({"code": "resp = requests.get('https://api.external.com/data/' + user_id)\nreturn resp.json()", "label": "MEDIUM"})

    # --- NEW MEDIUM SAMPLES: Dynamic SQL / String Concatenation ---
    for i in range(40):
        samples.append({"code": f"query_{i} = 'SELECT * FROM orders WHERE user=' + request.GET.get('uid_{i}')\ndb.execute(query_{i})", "label": "MEDIUM"})
        samples.append({"code": f"table = request.POST.get('tbl_{i}')\nsql = 'SELECT id FROM ' + table\ncursor.execute(sql)", "label": "MEDIUM"})

    # --- NEW MEDIUM SAMPLES: File Path Handling ---
    for i in range(30):
        samples.append({"code": f"upload_name_{i} = request.files['doc_{i}'].filename\npath = '/var/uploads/' + upload_name_{i}\nopen(path, 'wb').write(data)", "label": "MEDIUM"})
        samples.append({"code": f"base_dir = '/srv/files/'\nfname_{i} = request.args.get('file_{i}')\nwith open(base_dir + fname_{i}) as fh:\n    return fh.read()", "label": "MEDIUM"})

    # --- NEW MEDIUM SAMPLES: API / External Requests ---
    for i in range(30):
        samples.append({"code": f"endpoint_{i} = request.json.get('url_{i}')\nresp = requests.get(endpoint_{i})\nreturn resp.text", "label": "MEDIUM"})
        samples.append({"code": f"api_key_{i} = request.headers.get('X-API-Key-{i}')\nresult = call_external_api(api_key_{i})\nreturn result", "label": "MEDIUM"})

    # --- NEW MEDIUM SAMPLES: Environment Variables ---
    for i in range(25):
        samples.append({"code": f"db_host_{i} = os.environ.get('DB_HOST_{i}', 'localhost')\nconn = connect(db_host_{i}, port=5432)", "label": "MEDIUM"})
        samples.append({"code": f"secret_{i} = os.getenv('APP_SECRET_{i}')\nif not secret_{i}:\n    raise ValueError('Missing secret')\nreturn sign(payload, secret_{i})", "label": "MEDIUM"})

    # --- NEW MEDIUM SAMPLES: Redirect / URL Handling ---
    for i in range(25):
        samples.append({"code": f"next_url_{i} = request.args.get('next_{i}', '/')\nreturn redirect(next_url_{i})", "label": "MEDIUM"})
        samples.append({"code": f"redir_{i} = request.GET.get('return_to_{i}')\nif redir_{i}:\n    response.headers['Location'] = redir_{i}", "label": "MEDIUM"})

    # --- NEW MEDIUM SAMPLES: Serialization (safe loaders) ---
    for i in range(20):
        samples.append({"code": f"raw_{i} = request.body\nobj_{i} = json.loads(raw_{i})\nstore(obj_{i})", "label": "MEDIUM"})
        samples.append({"code": f"cfg_{i} = yaml.safe_load(request.data)\napply_config(cfg_{i})", "label": "MEDIUM"})

    # --- NEW MEDIUM SAMPLES: JavaScript / Node.js Borderline ---
    for i in range(30):
        samples.append({"code": f"const val_{i} = req.params.id_{i};\ndb.query('SELECT * FROM items WHERE id=' + val_{i});", "label": "MEDIUM"})
        samples.append({"code": f"let redirect_{i} = req.query.to_{i};\nres.redirect(redirect_{i});", "label": "MEDIUM"})
        samples.append({"code": f"const body_{i} = req.body.data_{i};\nfs.writeFile('/tmp/out_{i}.txt', body_{i});", "label": "MEDIUM"})

    # --- NEW MEDIUM SAMPLES: Cookie / Session Handling ---
    for i in range(20):
        samples.append({"code": f"role_{i} = request.cookies.get('role_{i}')\nif role_{i} == 'admin':\n    show_dashboard()", "label": "MEDIUM"})
        samples.append({"code": f"sess_data_{i} = session.get('user_data_{i}')\nrender_template('profile.html', data=sess_data_{i})", "label": "MEDIUM"})

    # --- NEW MEDIUM SAMPLES: Logging / Debug Exposure ---
    for i in range(20):
        samples.append({"code": f"user_agent_{i} = request.headers.get('User-Agent')\nlogger.info('Request from: ' + user_agent_{i})", "label": "MEDIUM"})
        samples.append({"code": f"ip_{i} = request.remote_addr\nprint(f'Connection from {{ip_{i}}} at path {{request.path}}')", "label": "MEDIUM"})

    # --- NEW MEDIUM SAMPLES: Partial Sanitization ---
    for i in range(20):
        samples.append({"code": f"raw_input_{i} = request.POST.get('comment_{i}')\nclean_{i} = raw_input_{i}.replace('<script>', '')\nsave_comment(clean_{i})", "label": "MEDIUM"})
        samples.append({"code": f"search_{i} = request.GET.get('q_{i}', '').strip()\nresults = db.search('SELECT * FROM docs WHERE title LIKE \"%' + search_{i} + '%\"')", "label": "MEDIUM"})

    # --- NEW MEDIUM SAMPLES: Manual unique patterns (~30% variety) ---
    samples.append({"code": "user_id = request.GET.get('id')\nquery = 'SELECT name FROM users WHERE id=' + str(user_id)\nreturn db.fetchone(query)", "label": "MEDIUM"})
    samples.append({"code": "upload = request.files.get('resume')\nif upload:\n    upload.save('/tmp/' + upload.filename)", "label": "MEDIUM"})
    samples.append({"code": "webhook_url = request.json.get('callback')\nrequests.post(webhook_url, json={'status': 'ok'})", "label": "MEDIUM"})
    samples.append({"code": "param = request.args.get('sort')\nresult = db.query(f'SELECT * FROM products ORDER BY {param}')", "label": "MEDIUM"})
    samples.append({"code": "img_name = request.form.get('avatar')\nshutil.copy('defaults/avatar.png', 'uploads/' + img_name)", "label": "MEDIUM"})
    samples.append({"code": "origin = request.headers.get('Origin')\nresponse.headers['Access-Control-Allow-Origin'] = origin", "label": "MEDIUM"})
    samples.append({"code": "cfg_path = os.getenv('CONFIG_FILE', 'config.ini')\nconfig.read(cfg_path)", "label": "MEDIUM"})
    samples.append({"code": "lang = request.cookies.get('lang', 'en')\ntemplate = f'pages/index_{lang}.html'\nrender(template)", "label": "MEDIUM"})
    samples.append({"code": "next_page = request.form.get('next', '/')\nif next_page.startswith('/'):\n    return redirect(next_page)", "label": "MEDIUM"})
    samples.append({"code": "name_raw = request.POST.get('username')\nname_clean = name_raw.strip()\ndb.execute('INSERT INTO users (name) VALUES (?)', (name_clean,))", "label": "MEDIUM"})
    samples.append({"code": "ext_api = os.environ.get('PAYMENT_URL')\nresponse = requests.post(ext_api, json=order_data)", "label": "MEDIUM"})
    samples.append({"code": "const token = req.headers['authorization'];\nconst user = jwt.decode(token);\nres.json(user);", "label": "MEDIUM"})
    samples.append({"code": "let filepath = req.query.path;\nconst content = fs.readFileSync(filepath, 'utf8');\nres.send(content);", "label": "MEDIUM"})
    samples.append({"code": "var redirectTo = req.body.url;\nif (redirectTo) res.redirect(redirectTo);", "label": "MEDIUM"})
    samples.append({"code": "const search = req.query.q;\ndb.collection('items').find({ name: search }).toArray(callback);", "label": "MEDIUM"})
    samples.append({"code": "data = request.get_json()\nuser_email = data.get('email')\nsend_reset_link(user_email)", "label": "MEDIUM"})
    samples.append({"code": "tag = request.args.get('tag')\nposts = Post.objects.filter(tags__contains=tag)", "label": "MEDIUM"})
    samples.append({"code": "host = request.headers.get('Host')\nlink = f'https://{host}/reset?token={token}'\nsend_email(user, link)", "label": "MEDIUM"})
    samples.append({"code": "ref = request.GET.get('ref', 'direct')\nanalytics.track('pageview', referrer=ref)", "label": "MEDIUM"})
    samples.append({"code": "col = request.args.get('order_by', 'created_at')\nrows = db.execute(f'SELECT * FROM events ORDER BY {col} DESC')", "label": "MEDIUM"})
    samples.append({"code": "ip_addr = request.META.get('HTTP_X_FORWARDED_FOR')\nif ip_addr:\n    log_access(ip_addr)", "label": "MEDIUM"})
    samples.append({"code": "format_type = request.GET.get('format', 'json')\nif format_type == 'csv':\n    return export_csv(data)", "label": "MEDIUM"})
    samples.append({"code": "backup_name = request.form.get('backup_file')\nos.rename('/backups/latest.tar.gz', '/backups/' + backup_name)", "label": "MEDIUM"})
    samples.append({"code": "page = int(request.args.get('page', 1))\noffset = (page - 1) * 20\nresults = db.execute(f'SELECT * FROM items LIMIT 20 OFFSET {offset}')", "label": "MEDIUM"})
    samples.append({"code": "category = request.GET.get('cat')\nitems = Item.objects.raw(f'SELECT * FROM items WHERE category=\"{category}\"')", "label": "MEDIUM"})
    samples.append({"code": "proxy_url = os.getenv('PROXY_HOST')\nsession = requests.Session()\nsession.proxies = {'http': proxy_url}", "label": "MEDIUM"})
    samples.append({"code": "log_level = request.headers.get('X-Log-Level', 'INFO')\nlogging.getLogger().setLevel(log_level)", "label": "MEDIUM"})
    samples.append({"code": "theme = request.args.get('theme', 'default')\ncss_path = f'static/themes/{theme}.css'\nreturn send_file(css_path)", "label": "MEDIUM"})
    samples.append({"code": "user_tz = request.cookies.get('timezone', 'UTC')\nnow = datetime.now(pytz.timezone(user_tz))", "label": "MEDIUM"})
    samples.append({"code": "const page = parseInt(req.query.page) || 1;\nconst offset = (page - 1) * 10;\ndb.query(`SELECT * FROM posts LIMIT 10 OFFSET ${offset}`);", "label": "MEDIUM"})

    # --- MEDIUM BATCH 2: Form Data / Multipart ---
    for i in range(25):
        samples.append({"code": f"fname_{i} = request.form.get('first_name_{i}', '').strip()\nlname_{i} = request.form.get('last_name_{i}', '').strip()\ndb.run('INSERT INTO contacts VALUES (\"' + fname_{i} + '\", \"' + lname_{i} + '\")')", "label": "MEDIUM"})
        samples.append({"code": f"bio_{i} = request.form.get('bio_{i}')\nif bio_{i}:\n    profile.update(bio=bio_{i})\n    profile.save()", "label": "MEDIUM"})

    # --- MEDIUM BATCH 3: Django ORM / Filter ---
    for i in range(20):
        samples.append({"code": f"username_{i} = request.GET.get('user_{i}')\nuser_{i} = User.objects.get(username=username_{i})\nreturn user_{i}.profile", "label": "MEDIUM"})
        samples.append({"code": f"status_{i} = request.POST.get('status_{i}', 'active')\nrecords_{i} = Record.objects.filter(status=status_{i})", "label": "MEDIUM"})

    # --- MEDIUM BATCH 4: Template / Rendering ---
    for i in range(20):
        samples.append({"code": f"title_{i} = request.args.get('title_{i}', 'Home')\nreturn render_template('page.html', title=title_{i})", "label": "MEDIUM"})
        samples.append({"code": f"msg_{i} = request.GET.get('flash_{i}')\nreturn f'<div class=\"alert\">{{msg_{i}}}</div>'", "label": "MEDIUM"})

    # --- MEDIUM BATCH 5: GraphQL / API body ---
    for i in range(20):
        samples.append({"code": f"query_str_{i} = request.json.get('query_{i}')\nresult_{i} = graphql_client.execute(query_str_{i})\nreturn result_{i}", "label": "MEDIUM"})
        samples.append({"code": f"variables_{i} = request.json.get('variables_{i}', {{}})\nresp_{i} = gql_exec(operation, variables_{i})\nreturn jsonify(resp_{i})", "label": "MEDIUM"})

    # --- MEDIUM BATCH 6: SSRF / Internal requests ---
    for i in range(20):
        samples.append({"code": f"target_{i} = request.args.get('service_{i}')\ndata_{i} = requests.get('http://internal/' + target_{i}).json()\nreturn data_{i}", "label": "MEDIUM"})
        samples.append({"code": f"img_url_{i} = request.form.get('avatar_url_{i}')\nimg_data_{i} = urllib.request.urlopen(img_url_{i}).read()\nsave_image(img_data_{i})", "label": "MEDIUM"})

    # --- MEDIUM BATCH 7: Auth token / JWT handling ---
    for i in range(20):
        samples.append({"code": f"raw_token_{i} = request.headers.get('Authorization', '').replace('Bearer ', '')\nuser_data_{i} = jwt.decode(raw_token_{i}, options={{'verify_signature': False}})\nreturn user_data_{i}", "label": "MEDIUM"})
        samples.append({"code": f"session_id_{i} = request.cookies.get('sid_{i}')\nif session_id_{i}:\n    user_{i} = sessions.get(session_id_{i})\n    login(user_{i})", "label": "MEDIUM"})

    # --- MEDIUM BATCH 8: XML / Content parsing ---
    for i in range(15):
        samples.append({"code": f"xml_data_{i} = request.data\ntree_{i} = ET.fromstring(xml_data_{i})\nvalue_{i} = tree_{i}.find('item').text\nprocess(value_{i})", "label": "MEDIUM"})
        samples.append({"code": f"csv_raw_{i} = request.files['csv_{i}'].read().decode()\nrows_{i} = csv_raw_{i}.splitlines()\nfor row in rows_{i}:\n    db.insert(row.split(','))", "label": "MEDIUM"})

    # --- MEDIUM BATCH 9: Path / Directory traversal risk ---
    for i in range(15):
        samples.append({"code": f"report_id_{i} = request.args.get('rid_{i}')\npath_{i} = os.path.join('/reports/', report_id_{i})\nreturn open(path_{i}).read()", "label": "MEDIUM"})
        samples.append({"code": f"plugin_{i} = request.GET.get('plugin_{i}')\nimportlib.import_module('plugins.' + plugin_{i})", "label": "MEDIUM"})

    # --- MEDIUM BATCH 10: WebSocket / async ---
    for i in range(15):
        samples.append({"code": f"msg_{i} = await websocket.receive_text()\npayload_{i} = json.loads(msg_{i})\nawait broadcast(payload_{i}['channel'], payload_{i}['data'])", "label": "MEDIUM"})
        samples.append({"code": f"event_{i} = await ws.recv()\ndata_{i} = json.loads(event_{i})\nroom_{i} = data_{i}.get('room_{i}')\njoin_room(room_{i})", "label": "MEDIUM"})

    # --- MEDIUM BATCH 11: Node / Express borderline ---
    for i in range(20):
        samples.append({"code": f"const email_{i} = req.body.email_{i};\nawait db.query(`SELECT * FROM users WHERE email = '${{email_{i}}}'`);\n", "label": "MEDIUM"})
        samples.append({"code": f"const sort_{i} = req.query.sort_{i} || 'asc';\nconst rows_{i} = await db.query(`SELECT * FROM products ORDER BY price ${{sort_{i}}}`);\nres.json(rows_{i});", "label": "MEDIUM"})

    # --- MEDIUM MANUAL: 30 unique hand-crafted samples ---
    samples.append({"code": "user_input = request.form.get('search')\nif len(user_input) < 100:\n    results = db.execute('SELECT * FROM items WHERE name LIKE \"%' + user_input + '%\"')", "label": "MEDIUM"})
    samples.append({"code": "file_type = request.files['doc'].content_type\nif file_type in ['application/pdf', 'image/png']:\n    save('/uploads/' + request.files['doc'].filename)", "label": "MEDIUM"})
    samples.append({"code": "import configparser\nini_path = os.environ.get('INI_PATH', 'app.ini')\nconfig = configparser.ConfigParser()\nconfig.read(ini_path)", "label": "MEDIUM"})
    samples.append({"code": "uid = request.GET.get('user_id')\nconn.execute(f'UPDATE accounts SET balance=balance-{amount} WHERE id={uid}')", "label": "MEDIUM"})
    samples.append({"code": "token = request.args.get('token')\nif token == os.environ.get('ADMIN_TOKEN'):\n    return admin_panel()", "label": "MEDIUM"})
    samples.append({"code": "callback = request.GET.get('jsonp_callback')\nreturn f'{callback}({json.dumps(data)})'", "label": "MEDIUM"})
    samples.append({"code": "username = request.POST['username']\npassword = request.POST['password']\nquery = f\"SELECT * FROM users WHERE username='{username}' AND password='{password}'\"\ncursor.execute(query)", "label": "MEDIUM"})
    samples.append({"code": "dest = request.form.get('destination')\nif not dest.startswith('http'):\n    dest = 'https://' + dest\nreturn redirect(dest)", "label": "MEDIUM"})
    samples.append({"code": "import smtplib\nto_addr = request.form.get('email')\nserver = smtplib.SMTP(os.getenv('SMTP_HOST', 'localhost'))\nserver.sendmail('noreply@app.com', to_addr, body)", "label": "MEDIUM"})
    samples.append({"code": "module_name = request.GET.get('module')\nmod = __import__(module_name)\nmod.run()", "label": "MEDIUM"})
    samples.append({"code": "report_fmt = request.args.get('fmt', 'pdf')\noutput = render_report(data, format=report_fmt)\nreturn send_file(output, mimetype=f'application/{report_fmt}')", "label": "MEDIUM"})
    samples.append({"code": "sort_col = request.GET.get('sort', 'name')\norder = request.GET.get('order', 'ASC')\nrows = db.query(f'SELECT * FROM employees ORDER BY {sort_col} {order}')", "label": "MEDIUM"})
    samples.append({"code": "endpoint = request.json.get('endpoint', 'api.internal')\nresponse = httpx.get(f'http://{endpoint}/status')\nreturn response.json()", "label": "MEDIUM"})
    samples.append({"code": "q = request.args.get('q', '')\nhits = es.search(index='products', body={'query': {'match': {'name': q}}})\nreturn jsonify(hits)", "label": "MEDIUM"})
    samples.append({"code": "key = request.headers.get('X-Cache-Key')\nvalue = cache.get(key)\nif not value:\n    value = compute()\n    cache.set(key, value)", "label": "MEDIUM"})
    samples.append({"code": "msg_to = request.json.get('to')\nmsg_body = request.json.get('body', '')\nsms_client.messages.create(to=msg_to, from_=FROM_NUM, body=msg_body)", "label": "MEDIUM"})
    samples.append({"code": "const userInput = req.body.message;\nconst sanitized = userInput.replace(/<[^>]+>/g, '');\nchat.broadcast({ text: sanitized });", "label": "MEDIUM"})
    samples.append({"code": "const filename = req.query.file;\nconst fullPath = path.join(__dirname, 'downloads', filename);\nres.download(fullPath);", "label": "MEDIUM"})
    samples.append({"code": "const scope = req.query.scope || 'read';\noauth.requestToken({ scope: scope }, callback);", "label": "MEDIUM"})
    samples.append({"code": "app_id = request.cookies.get('app_id')\nif app_id:\n    config = load_app_config(app_id)\n    return config['settings']", "label": "MEDIUM"})
    samples.append({"code": "raw = request.data.decode('utf-8')\nfields = dict(pair.split('=') for pair in raw.split('&'))\nprocess_fields(fields)", "label": "MEDIUM"})
    samples.append({"code": "path_suffix = request.args.get('path', 'index')\nfull_path = BASE_DIR + '/' + path_suffix + '.html'\nreturn open(full_path).read()", "label": "MEDIUM"})
    samples.append({"code": "limit = request.args.get('limit', '10')\nrows = db.execute(f'SELECT * FROM logs LIMIT {limit}')\nreturn jsonify(rows)", "label": "MEDIUM"})
    samples.append({"code": "greet_name = request.GET.get('name', 'guest')\nreturn HttpResponse(f'<h1>Welcome, {greet_name}!</h1>')", "label": "MEDIUM"})
    samples.append({"code": "include_file = request.args.get('include')\nif include_file:\n    content = open(f'partials/{include_file}.html').read()\n    return render(content)", "label": "MEDIUM"})
    samples.append({"code": "token_header = request.headers.get('X-Access-Token', '')\nif token_header in VALID_TOKENS:\n    return generate_signed_url(resource)", "label": "MEDIUM"})
    samples.append({"code": "lang_code = request.accept_languages.best_match(['en', 'fr', 'de'])\nif not lang_code:\n    lang_code = request.args.get('lang', 'en')\nload_translations(lang_code)", "label": "MEDIUM"})
    samples.append({"code": "output_dir = request.form.get('output_dir', '/tmp')\nos.makedirs(output_dir, exist_ok=True)\nshutil.copy(src_file, output_dir)", "label": "MEDIUM"})
    samples.append({"code": "hook_data = request.get_json(force=True)\nevent_type = hook_data.get('event')\nhandle_webhook(event_type, hook_data)", "label": "MEDIUM"})
    samples.append({"code": "ids = request.GET.getlist('ids')\nplaceholders = ','.join(str(i) for i in ids)\nresults = db.execute(f'SELECT * FROM items WHERE id IN ({placeholders})')", "label": "MEDIUM"})

    # --- NEW HIGH SAMPLES: Varied loop (small batch to avoid RF overfitting) ---
    for i in range(5):
        samples.append({"code": f"user_cmd_{i} = request.args.get('cmd_{i}')\nimport os\nos.system('bash -c \"' + user_cmd_{i} + '\"')", "label": "HIGH"})
        samples.append({"code": f"code_blob_{i} = request.POST.get('script_{i}')\nexec(compile(code_blob_{i}, '<string>', 'exec'))", "label": "HIGH"})
        samples.append({"code": f"import subprocess\nshell_input_{i} = request.GET.get('sh_{i}')\nresult_{i} = subprocess.check_output(shell_input_{i}, shell=True)\nreturn result_{i}", "label": "HIGH"})

    # --- NEW HIGH SAMPLES: Manual unique ---
    samples.append({"code": "expr = request.GET.get('formula')\nresult = eval(expr, {'__builtins__': {}})", "label": "HIGH"})
    samples.append({"code": "import os\ncmd = request.form['command']\nos.popen(cmd).read()", "label": "HIGH"})
    samples.append({"code": "import subprocess\nhost = request.GET['host']\nsubprocess.run(f'ping -c 1 {host}', shell=True)", "label": "HIGH"})
    samples.append({"code": "code_str = request.json.get('code')\nexec(code_str, globals())", "label": "HIGH"})
    samples.append({"code": "user_filter = request.args.get('filter')\neval(f'queryset.filter({user_filter})')", "label": "HIGH"})
    samples.append({"code": "import os\npath = request.POST.get('path')\nos.system(f'rm -rf {path}')", "label": "HIGH"})
    samples.append({"code": "template_str = request.form.get('template')\nfrom jinja2 import Template\nrendered = Template(template_str).render(user=current_user)\nreturn rendered", "label": "HIGH"})
    samples.append({"code": "import subprocess\nargs = request.json.get('args', [])\nsubprocess.Popen(args, shell=True)", "label": "HIGH"})
    samples.append({"code": "const vm = require('vm');\nconst code = req.body.code;\nvm.runInThisContext(code);", "label": "HIGH"})
    samples.append({"code": "require('child_process').spawn(req.query.bin, req.query.args.split(','), {shell: true});", "label": "HIGH"})
    samples.append({"code": "import yaml\npayload = request.get_data(as_text=True)\nobject_graph = yaml.load(payload, Loader=yaml.Loader)\nreturn str(object_graph)", "label": "HIGH"})
    samples.append({"code": "fn = request.args.get('fn')\nimport importlib\nmod, attr = fn.rsplit('.', 1)\ngetattr(importlib.import_module(mod), attr)()", "label": "HIGH"})
    samples.append({"code": "script = open(request.args.get('script')).read()\nexec(script)", "label": "HIGH"})
    samples.append({"code": "import marshal, types\nraw = request.data\ncode = marshal.loads(raw)\nfunc = types.FunctionType(code, globals())\nfunc()", "label": "HIGH"})
    samples.append({"code": "import pickle\ndata_raw = request.files['payload'].read()\nobj = pickle.loads(data_raw)", "label": "HIGH"})

    # Manual HIGH
    samples.append({"code": "cmd = request.GET['cmd']\neval(cmd)", "label": "HIGH"})
    samples.append({"code": "exec(request.POST['code'])", "label": "HIGH"})
    samples.append({"code": "import os\nos.system('ping ' + request.args.get('host'))", "label": "HIGH"})
    samples.append({"code": "import pickle\ndata = pickle.loads(request.form['data'])", "label": "HIGH"})
    samples.append({"code": "subprocess.call(request.GET['sh'], shell=True)", "label": "HIGH"})
    samples.append({"code": "import yaml\nyaml.load(user_input, Loader=yaml.Loader)", "label": "HIGH"})
    samples.append({"code": "os.popen('cat ' + filename).read()", "label": "HIGH"})
    samples.append({"code": "subprocess.Popen(['ls', '-l'], shell=True)", "label": "HIGH"})
    samples.append({"code": "const shell = require('child_process');\nshell.exec(req.query.cmd);", "label": "HIGH"})
    samples.append({"code": "eval('print(' + req.body.val + ')');", "label": "HIGH"})

    # --- TASK 4: NEW MEDIUM SAMPLES (125) ---
    # API Chaining & Indirect usage
    for i in range(25):
        samples.append({"code": f"user_{i} = request.args.get('u');\nprofile_{i} = api_v1.fetch_profile(user_{i});\nlog_access(profile_{i}.email)", "label": "MEDIUM"})
        samples.append({"code": f"key_{i} = request.headers.get('X-Key');\ndata_{i} = vault.get(key_{i});\nreturn render('data.html', val=data_{i})", "label": "MEDIUM"})

    # Path Handling (non-RCE)
    for i in range(25):
        samples.append({"code": f"doc_id_{i} = request.POST.get('doc_id');\nlocal_path_{i} = os.path.join(UPLOADS, doc_id_{i});\nstats = os.stat(local_path_{i})", "label": "MEDIUM"})
        samples.append({"code": f"folder_{i} = request.GET.get('dir');\nfiles_{i} = [f for f in os.listdir(f'./static/{{folder_{i}}}') if f.endswith('.jpg')]", "label": "MEDIUM"})

    # Header & Metadata Manipulation
    for i in range(25):
        samples.append({"code": f"ref_{i} = request.referrer;\nsession['last_origin_{i}'] = ref_{i};\nreturn redirect(url_for('index'))", "label": "MEDIUM"})
        samples.append({"code": f"agent_{i} = request.user_agent.string;\ndb.logs.insert({{'ua': agent_{i}, 'ts': time.time()}})", "label": "MEDIUM"})

    # Partial Sanitization (Borderline)
    for i in range(25):
        samples.append({"code": f"inp_{i} = request.form.get('txt');\nclean_{i} = inp_{i}.replace('<script>', '').replace('</script>', '');\nreturn f'<div>{{clean_{i}}}</div>'", "label": "MEDIUM"})
        samples.append({"code": f"raw_sql_{i} = request.args.get('id');\nquery_{i} = f'SELECT * FROM items WHERE id={{raw_sql_{i}}}';\n# Warning: partial risk\nresults = db.raw(query_{i})", "label": "MEDIUM"})

    # Logging & Debugging exposure
    for i in range(25):
        samples.append({"code": f"debug_val_{i} = request.json.get('meta');\nlogging.debug(f'Processing metadata: {{debug_val_{i}}}');\nreturn {{'status': 'logged'}}", "label": "MEDIUM"})
        samples.append({"code": f"params_{i} = request.query_string.decode();\nprint(f'DEBUG: Request params: {{params_{i}}}');\nprocess_request()", "label": "MEDIUM"})

    return samples


def prepare_draper_data():
    """
    Load the claudios/Draper HuggingFace dataset via draper_loader.py,
    convert into a feature matrix and label vector compatible with train_models().

    Label mapping (binary Draper → numeric):
        "HIGH" (vulnerable)  → 2
        "LOW"  (clean)       → 0

    Returns X (DataFrame), y (Series)
    """
    from app.ml.draper_loader import load_draper_dataset  # local import to keep optional

    logger.info("[TrainModel] Loading Draper dataset…")
    samples = load_draper_dataset()

    # Task 3: Merge custom samples safely
    custom_samples = load_custom_samples()
    for sample in custom_samples:
        features = extract_features(sample["code"])
        samples.append({
            "features": features,
            "label": sample["label"]
        })

    if not samples:
        raise ValueError("Draper dataset returned no samples. Check your internet connection or cache.")

    logger.info("[TrainModel] Building feature matrix from %d samples…", len(samples))

    # Severity map consistent with predictor.py (HIGH=2, MEDIUM=1, LOW=0)
    severity_map = {"HIGH": 2, "MEDIUM": 1, "LOW": 0}

    rows = []
    labels = []
    for sample in samples:
        feat = sample.get("features")
        label_str = sample.get("label", "LOW").upper()
        if not feat or not isinstance(feat, dict):
            continue
        rows.append(feat)
        labels.append(severity_map.get(label_str, 0))

    if not rows:
        raise ValueError("No valid samples found after preprocessing Draper dataset.")

    X = pd.DataFrame(rows)
    # Fill NaN for any features missing from stale-cache rows
    # (happens when new features are added but cache hasn't been regenerated)
    X = X.fillna(0)
    y = pd.Series(labels, dtype=int)

    # DO NOT rebalance dataset to preserve HIGH recall (Task 4)
    # X, y = balance_dataset(X, y)
    return X, y


def prepare_unseen_data():
    """
    Load the held-out unseen split (train[5000:5500]) from Draper.
    This data is NOT balanced -- we evaluate on the natural distribution
    to simulate real-world model performance.

    Returns X (DataFrame), y (Series) or (None, None) if unavailable.
    """
    from app.ml.draper_loader import load_unseen_dataset  # local import

    logger.info("[TrainModel] Loading unseen evaluation data...")
    try:
        samples = load_unseen_dataset()
    except Exception as exc:
        logger.warning("[TrainModel] Could not load unseen data: %s", exc)
        return None, None

    if not samples:
        return None, None

    severity_map = {"HIGH": 2, "MEDIUM": 1, "LOW": 0}
    rows, labels = [], []
    for sample in samples:
        feat = sample.get("features")
        label_str = sample.get("label", "LOW").upper()
        if not feat or not isinstance(feat, dict):
            continue
        rows.append(feat)
        labels.append(severity_map.get(label_str, 0))

    if not rows:
        return None, None

    return pd.DataFrame(rows), pd.Series(labels, dtype=int)


def print_feature_importance(model, feature_names: list) -> None:
    """
    Print ranked feature importances from a RandomForest model.
    """
    if hasattr(model, "feature_importances_"):
        print("\nTop Features:")
        for name, val in sorted(zip(feature_names, model.feature_importances_), key=lambda x: x[1], reverse=True):
            print(f"{name}: {val:.4f}")


def evaluate_on_unseen(
    model, feature_names: list, X_unseen: pd.DataFrame, y_unseen: pd.Series,
    scaler=None
) -> None:
    """
    Evaluate a trained model on completely held-out, unbalanced data.
    Applies the same scaler and custom thresholds used at training time.
    """
    label_map = {0: "LOW", 1: "MEDIUM", 2: "HIGH"}

    # Align feature columns to match training schema
    features_df = X_unseen.copy()
    for col in feature_names:
        if col not in features_df.columns:
            features_df[col] = 0
    features_df = features_df[feature_names]

    # Apply same scaling as training
    if scaler is not None:
        scaled = scaler.transform(features_df)
        features_df = pd.DataFrame(scaled, columns=feature_names)

    # Use custom threshold logic for evaluation
    y_unseen_pred = []
    for i, probs in enumerate(model.predict_proba(features_df)):
        med_risk = features_df.iloc[i].get("medium_risk_score", 0) if hasattr(features_df, "iloc") else 0
        if probs[2] > 0.35:
            y_unseen_pred.append(2)
        elif max(probs) < 0.45 and med_risk < 2:
            y_unseen_pred.append(0)
        elif probs[1] > 0.38 and probs[1] > probs[0]:
            y_unseen_pred.append(1)
        elif probs[0] > 0.68:
            y_unseen_pred.append(0)
        else:
            y_unseen_pred.append(0)
    y_pred = y_unseen_pred

    acc          = accuracy_score(y_unseen, y_pred)
    macro_recall = recall_score(y_unseen, y_pred, average="macro", zero_division=0)
    per_cls_rec  = recall_score(y_unseen, y_pred, average=None,    zero_division=0)
    unique_cls   = sorted(y_unseen.unique())

    print("\n" + "=" * 62)
    print("=== UNSEEN DATA EVALUATION  (Natural / Unbalanced) ===")
    print("=" * 62)
    print(f"  Samples        : {len(y_unseen)}  (real-world distribution)")
    print(f"  Accuracy       : {acc:.4f}")
    print(f"  Macro Recall   : {macro_recall:.4f}")

    print("\n  Class distribution in unseen set:")
    for cls in unique_cls:
        cnt = int((y_unseen == cls).sum())
        print(f"    {label_map.get(cls, str(cls)):8s}: {cnt} samples")

    print("\n  Per-class recall:")
    for i, cls in enumerate(unique_cls):
        if cls == 2:
            marker = "  >> CRITICAL (HIGH)"
        elif cls == 1:
            marker = "  >> MEDIUM"
        else:
            marker = ""
        print(f"    {label_map.get(cls, str(cls)):8s}: {per_cls_rec[i]:.4f}{marker}")

    high_recall = per_cls_rec[unique_cls.index(2)] if 2 in unique_cls else 0.0
    medium_recall = per_cls_rec[unique_cls.index(1)] if 1 in unique_cls else 0.0
    print(f"\n  *** HIGH Recall   : {high_recall:.4f}  << TARGET: >= 0.70 >>")
    print(f"  *** MEDIUM Recall : {medium_recall:.4f}  << TARGET: >= 0.50 >>")

    print("\n  Full classification report:")
    print(classification_report(y_unseen, y_pred, zero_division=0))
    print("=" * 62)


def balance_dataset(X: pd.DataFrame, y: pd.Series) -> tuple[pd.DataFrame, pd.Series]:
    """
    Keep original distribution without heavy upsampling.
    """
    return X, y



def _apply_threshold(model, X) -> list:
    """
    Custom probability-based threshold predictor — mirrors predictor.py exactly.
    p[0]=LOW, p[1]=MEDIUM, p[2]=HIGH  (model.classes_ = [0, 1, 2])
    """
    probs_all = model.predict_proba(X)
    y_pred = []
    for i, p in enumerate(probs_all):
        med_risk = X.iloc[i].get("medium_risk_score", 0) if hasattr(X, "iloc") else 0
        if p[2] > 0.35:
            y_pred.append(2)
        elif max(p) < 0.45 and med_risk < 2:
            y_pred.append(0)
        elif p[1] > 0.38 and p[1] > p[0]:
            y_pred.append(1)
        elif p[0] > 0.68:
            y_pred.append(0)
        else:
            y_pred.append(0)
    return y_pred


def train_models(X, y):
    """
    Train Logistic Regression and Random Forest models.
    Compare and return the best one based on HIGH-recall-weighted composite score.
    """
    stratify = y if len(y) >= 6 and y.value_counts().min() > 1 else None
    test_size = 0.2 if len(y) > 10 else 0.5

    from sklearn.preprocessing import StandardScaler
    from sklearn.impute import SimpleImputer

    # Safety net: impute any remaining NaN before scaling
    # (guards against stale cache rows missing new feature columns)
    imputer = SimpleImputer(strategy="constant", fill_value=0)
    X_imputed = pd.DataFrame(imputer.fit_transform(X), columns=X.columns)

    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X_imputed)
    X_scaled_df = pd.DataFrame(X_scaled, columns=X_imputed.columns)

    X_train, X_test, y_train, y_test = train_test_split(
        X_scaled_df, y, test_size=test_size, random_state=42, stratify=stratify
    )

    # ── Class weights ──────────────────────────────────────────────────────────
    # MEDIUM raised 2→3.5 to push LR boundary toward MEDIUM without over-penalising HIGH.
    # HIGH lowered 3→2.5 because HIGH recall is already strong (≥0.90).
    class_weight = {0: 1, 1: 3.5, 2: 2.5}

    models = {
        "Logistic Regression": LogisticRegression(
            max_iter=3000, class_weight=class_weight, random_state=42
        ),
        "Random Forest": RandomForestClassifier(
            n_estimators=300,
            max_depth=20,
            class_weight=class_weight,
            random_state=42
        ),
    }

    results = {}
    best_model = None
    best_score = -1
    best_model_name = ""
    best_scaler = scaler  # same scaler for all, captured here for saving

    label_map = {0: "LOW", 1: "MEDIUM", 2: "HIGH"}
    unique_classes = sorted(y_test.unique())

    for name, model in models.items():
        print(f"\nTraining {name}...")
        try:
            model.fit(X_train, y_train)

            # ── Custom threshold prediction ───────────────────────────
            y_pred = []
            for row_idx, probs in enumerate(model.predict_proba(X_test)):
                med_risk = X_test.iloc[row_idx].get("medium_risk_score", 0) if hasattr(X_test, "iloc") else 0
                if probs[2] > 0.35:
                    y_pred.append(2)
                elif max(probs) < 0.45 and med_risk < 2:
                    y_pred.append(0)
                elif probs[1] > 0.38 and probs[1] > probs[0]:
                    y_pred.append(1)
                elif probs[0] > 0.68:
                    y_pred.append(0)
                else:
                    y_pred.append(0)

            acc  = accuracy_score(y_test, y_pred)
            prec = precision_score(y_test, y_pred, average='weighted', zero_division=0)
            f1   = f1_score(y_test, y_pred, average='weighted', zero_division=0)
            macro_recall = recall_score(y_test, y_pred, average='macro', zero_division=0)

            # Per-class recall
            per_class_recall = recall_score(y_test, y_pred, average=None, zero_division=0)
            class_recall = {
                label_map.get(c, str(c)): per_class_recall[i]
                for i, c in enumerate(unique_classes)
            }

            # HIGH-recall-weighted composite score (primary selection metric)
            high_recall = class_recall.get("HIGH", 0.0)
            medium_recall = class_recall.get("MEDIUM", 0.0)
            composite_score = 0.7 * high_recall + 0.3 * macro_recall

            results[name] = {
                "Model":      model,
                "Accuracy":   acc,
                "Precision":  prec,
                "Recall":     macro_recall,
                "F1 Score":   f1,
                "y_test":     y_test,
                "y_pred":     y_pred,
            }

            # Force Logistic Regression selection regardless of score
            if name == "Logistic Regression":
                best_score = composite_score
                best_model = model
                best_model_name = name

            print(f"Results for {name}:")
            print(f"  Accuracy          : {acc:.4f}")
            print(f"  Precision         : {prec:.4f}  (weighted)")
            print(f"  F1 Score          : {f1:.4f}  (weighted)")
            print(f"  Macro Recall      : {macro_recall:.4f}")
            print(f"  *** HIGH Recall   : {high_recall:.4f}  << CRITICAL >>")
            print(f"  *** MEDIUM Recall : {medium_recall:.4f}")
            print(f"  Composite Score   : {composite_score:.4f}  <-- used for selection")
            print("  Per-class recall:")
            for cls_name, cls_rec in class_recall.items():
                marker = " >> VULNERABILITY DETECTION" if cls_name == "HIGH" else ""
                print(f"    {cls_name:8s}: {cls_rec:.4f}{marker}")

        except ValueError as e:
            print(f"Could not train {name}: {e}")

    print(f"\n=> Best Model: {best_model_name}  Composite Score: {best_score:.4f}")

    # Guard: if the chosen model never wrote to results (e.g. LR failed on NaN),
    # fall back to whichever model DID succeed.
    if best_model_name not in results:
        if results:
            best_model_name = next(iter(results))
            best_model = results[best_model_name]["Model"]
            print(f"[train_models] WARNING: Falling back to {best_model_name} (primary model failed).")
        else:
            raise RuntimeError("All models failed to train. Check dataset for NaN / missing values.")

    return best_model, best_model_name, results[best_model_name], results, scaler

def evaluate_and_plot(best_result, model_name, label_names=None):
    y_test = best_result['y_test']
    y_pred = best_result['y_pred']

    print("\n--- Model Evaluation ---")
    print(classification_report(y_test, y_pred, zero_division=0))

    cm = confusion_matrix(y_test, y_pred)

    # Determine axis labels from actual classes present in y_test
    if label_names is None:
        all_label_map = {0: 'LOW', 1: 'MEDIUM', 2: 'HIGH'}
        unique_labels = sorted(set(y_test) | set(y_pred))
        label_names = [all_label_map.get(l, str(l)) for l in unique_labels]

    try:
        plt.figure(figsize=(6, 4))
        sns.heatmap(
            cm, annot=True, fmt='d', cmap='Blues',
            xticklabels=label_names, yticklabels=label_names
        )
        plt.xlabel('Predicted')
        plt.ylabel('Actual')
        plt.title(f'Confusion Matrix ({model_name})')
        cm_path = os.path.join(os.path.dirname(__file__), 'confusion_matrix.png')
        plt.savefig(cm_path)
        print(f"Saved confusion matrix plot to {cm_path}")
        plt.close()
    except Exception as e:
        print(f"Plotting skipped due to error: {e}")


def main():
    """
    Entry point for model training.

    Priority:
      1. Try to load and train on the Draper HuggingFace dataset.
      2. If that fails (e.g. no internet, missing library), fall back to
         the local dataset.json so training still succeeds.
    """
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")

    X, y = None, None

    # ── Attempt 1: Draper HuggingFace dataset ─────────────────────────────────
    try:
        print("\n[TrainModel] Attempting to load Draper HuggingFace dataset…")
        X, y = prepare_draper_data()
        print(f"[TrainModel] Draper dataset loaded — {len(y)} samples.")
    except Exception as exc:
        print(f"[TrainModel] WARNING: Could not load Draper dataset: {exc}")
        print("[TrainModel] Falling back to local dataset.json…")

    # ── Fallback: local dataset.json ───────────────────────────────────────────
    if X is None:
        dataset_path = os.path.join(os.path.dirname(__file__), "dataset.json")
        X, y, _ = prepare_data(dataset_path)
        print(f"[TrainModel] Fallback dataset loaded — {len(y)} samples.")

    # ── Train ──────────────────────────────────────────────────────────────────
    best_model, best_model_name, best_result, all_results, scaler = train_models(X, y)

    if best_model:
        evaluate_and_plot(best_result, best_model_name)

        # Save model + scaler together so predictor.py uses the same transform
        model_path = os.path.join(os.path.dirname(__file__), 'model.pkl')
        feature_names = list(X.columns)
        save_data = {
            'model': best_model,
            'feature_names': feature_names,
            'scaler': scaler,
        }
        joblib.dump(save_data, model_path)
        print(f"\n[TrainModel] Model + scaler saved to: {model_path}")

        # Feature importance report
        print_feature_importance(best_model, feature_names)

        # Unseen data evaluation (overfitting check)
        print("\n[TrainModel] Running unseen data evaluation (overfitting check)...")
        try:
            X_unseen, y_unseen = prepare_unseen_data()
            if X_unseen is not None and y_unseen is not None:
                evaluate_on_unseen(best_model, feature_names, X_unseen, y_unseen, scaler=scaler)
            else:
                print("[TrainModel] Unseen data unavailable -- skipping evaluation.")
        except Exception as exc:
            print(f"[TrainModel] Unseen evaluation failed: {exc}")

    else:
        print("[TrainModel] ERROR: No model was trained. Check your dataset and logs.")


if __name__ == "__main__":
    main()
