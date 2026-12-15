"""Offline, first-install account initialization; never print credentials."""
import base64
import hashlib
import pathlib
import secrets
import subprocess
import zipfile

env = dict(line.split('=', 1) for line in pathlib.Path('/etc/syu-utm/syu-utm.env').read_text().splitlines() if '=' in line)
password = secrets.token_urlsafe(24)
salt = secrets.token_bytes(16)
hashed = 'pbkdf2$120000$' + base64.b64encode(salt).decode() + '$' + base64.b64encode(hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 120000)).decode()
with zipfile.ZipFile('/opt/syu-utm/syu-utm.jar') as jar:
    name = next(n for n in jar.namelist() if n.startswith('BOOT-INF/lib/h2-') and n.endswith('.jar'))
    pathlib.Path('/root/syu-h2.jar').write_bytes(jar.read(name))
sql = pathlib.Path('/root/syu-bootstrap.sql')
sql.write_text("UPDATE administrator_account SET password_hash='"+hashed+"' WHERE username='admin';\nUPDATE administrator_account SET active=FALSE WHERE username='security01';\n")
sql.chmod(0o600)
subprocess.run(['java', '-cp', '/root/syu-h2.jar', 'org.h2.tools.RunScript', '-url', 'jdbc:h2:file:/var/lib/syu-utm/data/syu-utm;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DEFAULT_NULL_ORDERING=HIGH', '-user', 'sa', '-password', env['UTM_DB_PASSWORD'], '-script', str(sql)], check=True)
credentials = pathlib.Path('/root/syu-utm-initial-login.txt')
credentials.write_text('URL: https://115.68.195.250/login\nUsername: admin\nPassword: '+password+'\nRegister your authenticator using the QR code shown at first login.\n')
credentials.chmod(0o600)
sql.unlink()
pathlib.Path('/root/syu-h2.jar').unlink()
