import sqlite3
import os
from datetime import datetime, timezone

# Create db directory if it doesn't exist
os.makedirs('db', exist_ok=True)

# Remove old DBs to ensure schema updates are applied
for f in ('db/os.db', 'db/users_alice.db'):
    try:
        if os.path.exists(f):
            os.remove(f)
    except Exception:
        pass

# ============= OS.DB =============
os_conn = sqlite3.connect('db/os.db')
os_cursor = os_conn.cursor()

# Create files table
os_cursor.execute('''
CREATE TABLE IF NOT EXISTS files (
    id INTEGER PRIMARY KEY,
    path TEXT UNIQUE NOT NULL,
    content BLOB,
    permissions TEXT NOT NULL DEFAULT '0644',
    owner TEXT NOT NULL,
    owner_group TEXT NOT NULL,
    size INTEGER NOT NULL DEFAULT 0,
    mtime TEXT NOT NULL,
    atime TEXT NOT NULL,
    ctime TEXT NOT NULL,
    is_dir BOOLEAN NOT NULL DEFAULT 0
)
''')

# Get ISO timestamp
now = datetime.now(timezone.utc).isoformat()

system_files = [
    # Authentic Debian/Ubuntu MOTD and banner
    ('/etc/motd', b'Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-84-generic x86_64)\n\n * Documentation:  https://help.ubuntu.com\n * Management:     https://landscape.canonical.com\n * Support:        https://ubuntu.com/advantage\n', '0644', 'root', 'root', 0),
    ('/etc/issue', b'Ubuntu 22.04.3 LTS \\n \\l\n', '0644', 'root', 'root', 0),
    ('/etc/hostname', b'debian-honeypot', '0644', 'root', 'root', 0),
    ('/etc/os-release', b'NAME="Ubuntu"\nVERSION="22.04.3 LTS (Jammy Jellyfish)"\nID=ubuntu\n', '0644', 'root', 'root', 0),
    ('/etc/lsb-release', b'DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE=22.04\nDISTRIB_CODENAME=jammy\nDISTRIB_DESCRIPTION="Ubuntu 22.04.3 LTS"\n', '0644', 'root', 'root', 0),
    ('/etc/profile', b'export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n', '0644', 'root', 'root', 0),
    ('/etc/bash.bashrc', b'# System-wide .bashrc file for interactive bash shells.\n', '0644', 'root', 'root', 0),
    ('/etc/sudoers', b'root ALL=(ALL:ALL) ALL\n', '0440', 'root', 'root', 0),
    ('/etc/hosts', b'127.0.0.1\tlocalhost\n::1\t\tlocalhost\n', '0644', 'root', 'root', 0),
    ('/etc/network/interfaces', b'auto lo\niface lo inet loopback\n\nauto eth0\niface eth0 inet dhcp\n', '0644', 'root', 'root', 0),
    ('/etc/ssh/sshd_config', b'Port 22\nPermitRootLogin no\nPasswordAuthentication yes\n', '0600', 'root', 'root', 0),
    # Fake but plausible passwd/shadow/group
    ('/etc/passwd', b'root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000:Alice:/home/alice:/bin/bash\n', '0644', 'root', 'root', 0),
    ('/etc/shadow', b'root:*:19408:0:99999:7:::\nalice:$6$saltsalt$hashhashhash:19408:0:99999:7:::\n', '0600', 'root', 'root', 0),
    ('/etc/group', b'root:x:0:\nalice:x:1000:\nusers:x:1001:alice\n', '0644', 'root', 'root', 0),
    # System binaries (stubs)
    ('/bin/ls', b'#!/bin/bash\necho listing', '0755', 'root', 'root', 0),
    ('/bin/cat', b'#!/bin/bash\necho content', '0755', 'root', 'root', 0),
    ('/bin/pwd', b'#!/bin/bash\necho /home/alice', '0755', 'root', 'root', 0),
    ('/bin/whoami', b'#!/bin/bash\necho alice', '0755', 'root', 'root', 0),
    ('/bin/uname', b'#!/bin/bash\necho Linux', '0755', 'root', 'root', 0),
    ('/bin/vim', b'#!/bin/bash\necho "VIM - Vi IMproved stub"; sleep 1', '0755', 'root', 'root', 0),
    ('/bin/nano', b'#!/bin/bash\necho "GNU nano stub"; sleep 1', '0755', 'root', 'root', 0),
    # System directories
    ('/', None, '0755', 'root', 'root', 1),
    ('/etc', None, '0755', 'root', 'root', 1),
    ('/bin', None, '0755', 'root', 'root', 1),
    ('/usr', None, '0755', 'root', 'root', 1),
    ('/usr/bin', None, '0755', 'root', 'root', 1),
    ('/usr/share', None, '0755', 'root', 'root', 1),
    ('/usr/share/doc', None, '0755', 'root', 'root', 1),
    ('/usr/share/man', None, '0755', 'root', 'root', 1),
    ('/usr/share/zoneinfo', None, '0755', 'root', 'root', 1),
    ('/var', None, '0755', 'root', 'root', 1),
    ('/var/log', None, '0755', 'root', 'root', 1),
    ('/var/tmp', None, '1777', 'root', 'root', 1),
    ('/var/run', None, '0755', 'root', 'root', 1),
    ('/var/mail', None, '0755', 'root', 'root', 1),
    ('/tmp', None, '1777', 'root', 'root', 1),
    ('/lib', None, '0755', 'root', 'root', 1),
    ('/lib64', None, '0755', 'root', 'root', 1),
    ('/sbin', None, '0755', 'root', 'root', 1),
    ('/dev', None, '0755', 'root', 'root', 1),
    ('/run', None, '0755', 'root', 'root', 1),
    ('/media', None, '0755', 'root', 'root', 1),
    ('/mnt', None, '0755', 'root', 'root', 1),
    ('/srv', None, '0755', 'root', 'root', 1),
    ('/proc', None, '0555', 'root', 'root', 1),
]

for path, content, perms, owner, group, is_dir in system_files:
    # If content is str, encode as utf-8
    if isinstance(content, str):
        content_bytes = content.encode('utf-8')
    else:
        content_bytes = content
    size = len(content_bytes) if content_bytes else 0
    os_cursor.execute('''
    INSERT OR IGNORE INTO files (path, content, permissions, owner, owner_group, size, mtime, atime, ctime, is_dir)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (path, content_bytes, perms, owner, group, size, now, now, now, is_dir))

os_conn.commit()
os_conn.close()
print("✓ os.db created with system files")

# ============= USERS_ALICE.DB =============
user_conn = sqlite3.connect('db/users_alice.db')
user_cursor = user_conn.cursor()

# Create files table (identical to os.db)
user_cursor.execute('''
CREATE TABLE IF NOT EXISTS files (
    id INTEGER PRIMARY KEY,
    path TEXT UNIQUE NOT NULL,
    content BLOB,
    permissions TEXT NOT NULL DEFAULT '0644',
    owner TEXT NOT NULL,
    owner_group TEXT NOT NULL,
    size INTEGER NOT NULL DEFAULT 0,
    mtime TEXT NOT NULL,
    atime TEXT NOT NULL,
    ctime TEXT NOT NULL,
    is_dir BOOLEAN NOT NULL DEFAULT 0
)
''')

# Create users table
user_cursor.execute('''
CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY,
    password_hash TEXT,
    home_dir TEXT,
    description TEXT,
    role TEXT,
    company TEXT,
    location TEXT
)
''')

# Insert alice user
user_cursor.execute('''
INSERT INTO users (username, password_hash, home_dir, description, role, company, location)
VALUES (?, ?, ?, ?, ?, ?, ?)
''', ('alice', 'alice123', '/home/alice', 'Alice Developer', 'Engineer', 'Tech Corp', 'San Francisco, CA'))

user_files = [
    ('/home', None, '0755', 'root', 'root', 1),
    ('/home/alice', None, '0755', 'alice', 'users', 1),
    ('/home/alice/.bashrc', b'export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\nalias ll="ls -la"\n', '0644', 'alice', 'users', 0),
    ('/home/alice/.bash_profile', b'if [ -f ~/.bashrc ]; then\n  source ~/.bashrc\nfi\n', '0644', 'alice', 'users', 0),
    ('/home/alice/.profile', b'export PATH=$PATH:/home/alice/bin\n', '0644', 'alice', 'users', 0),
    ('/home/alice/.vimrc', b'set number\nsyntax on\n', '0644', 'alice', 'users', 0),
    ('/home/alice/.nanorc', b'set linenumbers\n', '0644', 'alice', 'users', 0),
    ('/home/alice/.gitconfig', b'[user]\n\temail = alice@example.com\n', '0644', 'alice', 'users', 0),
    ('/home/alice/.history', b'ls\ncd projects\nvim notes.txt\n', '0644', 'alice', 'users', 0),
    ('/home/alice/.ssh', None, '0700', 'alice', 'users', 1),
    ('/home/alice/.ssh/authorized_keys', b'ssh-rsa AAAAB3... user@localhost\n', '0600', 'alice', 'users', 0),
    ('/home/alice/projects', None, '0755', 'alice', 'users', 1),
    ('/home/alice/projects/notes.txt', b'Project ideas:\n- Implement VFS\n- Add LLM integration\n- Docker scaling\n', '0644', 'alice', 'users', 0),
    ('/home/alice/Documents', None, '0755', 'alice', 'users', 1),
    ('/home/alice/Documents/resume.txt', b'Alice Developer\nSkills: Rust, Python, Systems Design\n', '0644', 'alice', 'users', 0),
    ('/home/alice/Downloads', None, '0755', 'alice', 'users', 1),
    ('/home/alice/Pictures', None, '0755', 'alice', 'users', 1),
    ('/home/alice/Music', None, '0755', 'alice', 'users', 1),
    ('/home/alice/Videos', None, '0755', 'alice', 'users', 1),
    ('/home/alice/Desktop', None, '0755', 'alice', 'users', 1),
    ('/home/alice/.cache', None, '0700', 'alice', 'users', 1),
    ('/home/alice/.local', None, '0700', 'alice', 'users', 1),
    ('/home/alice/.config', None, '0700', 'alice', 'users', 1),
    # Example fake doc
    ('/home/alice/Documents/confidential.txt', 'Confidential: Project Māyājāl PoC\nDo not share.\n', '0600', 'alice', 'users', 0),
    # Example fake PDF (as text stub)
    ('/home/alice/Documents/sample.pdf', b'%PDF-1.4\n%Fake PDF file\n', '0600', 'alice', 'users', 0),
    # Example fake Word doc (as text stub)
    ('/home/alice/Documents/sample.docx', b'PK\x03\x04FakeWordDoc', '0600', 'alice', 'users', 0),
]

for path, content, perms, owner, group, is_dir in user_files:
    # If content is str, encode as utf-8
    if isinstance(content, str):
        content_bytes = content.encode('utf-8')
    else:
        content_bytes = content
    size = len(content_bytes) if content_bytes else 0
    user_cursor.execute('''
    INSERT OR IGNORE INTO files (path, content, permissions, owner, owner_group, size, mtime, atime, ctime, is_dir)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (path, content_bytes, perms, owner, group, size, now, now, now, is_dir))

user_conn.commit()
user_conn.close()
print("✓ users_alice.db created with alice's files")

# Verify
print("\nos.db contents:")
os_verify = sqlite3.connect('db/os.db')
result = os_verify.execute('SELECT COUNT(*) FROM files').fetchone()
print(f"  - Total files: {result[0]}")
os_verify.close()

print("users_alice.db contents:")
user_verify = sqlite3.connect('db/users_alice.db')
result = user_verify.execute('SELECT COUNT(*) FROM files').fetchone()
print(f"  - Total files: {result[0]}")
result = user_verify.execute('SELECT COUNT(*) FROM users').fetchone()
print(f"  - Total users: {result[0]}")
user_verify.close()

print("\n✓ All databases created successfully!")
