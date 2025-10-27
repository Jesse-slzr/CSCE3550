import sys
import traceback
from http.server import BaseHTTPRequestHandler, HTTPServer
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from urllib.parse import urlparse, parse_qs
import base64
import json
import jwt
import datetime
import sqlite3
import time

print("[DEBUG] Starting JWKS server script...")

# --- Global Exception Logger ---
def handle_exception(exc_type, exc_value, exc_traceback):
    if issubclass(exc_type, KeyboardInterrupt):
        sys.__excepthook__(exc_type, exc_value, exc_traceback)
        return
    print("".join(traceback.format_exception(exc_type, exc_value, exc_traceback)))

sys.excepthook = handle_exception

# --- Database Setup ---
DB_file = "totally_not_my_privateKeys.db"

def db():
    connection = sqlite3.connect(DB_file)
    curr = connection.cursor()
    curr.execute("""
        CREATE TABLE IF NOT EXISTS keys(
            kid INTEGER PRIMARY KEY AUTOINCREMENT,
            key TEXT NOT NULL,
            exp INTEGER NOT NULL
        )
    """)
    connection.commit()
    return connection


def insert_key(exp: int, key_pem: str):
    connection = db()
    curr = connection.cursor()
    curr.execute("INSERT INTO keys(exp, key) VALUES(?, ?)", (exp, key_pem))
    connection.commit()
    connection.close()


def get_keys(expired=False):
    connection = db()
    curr = connection.cursor()
    now = int(time.time())
    if expired:
        curr.execute("SELECT * FROM keys WHERE exp <= ?", (now,))
    else:
        curr.execute("SELECT * FROM keys WHERE exp > ?", (now,))
    rows = curr.fetchall()
    connection.close()
    return rows


hostName = "localhost"
serverPort = 8080

# --- RSA Key Setup ---
print("[DEBUG] Generating RSA keys...")
private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
expired_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

pem = private_key.private_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PrivateFormat.TraditionalOpenSSL,
    encryption_algorithm=serialization.NoEncryption()
)
expired_pem = expired_key.private_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PrivateFormat.TraditionalOpenSSL,
    encryption_algorithm=serialization.NoEncryption()
)

conn = db()
c = conn.cursor()
c.execute("SELECT COUNT(*) FROM keys")
if c.fetchone()[0] == 0:
    print("[INFO] Database was empty. New keys have been generated and inserted.")
    now = int(time.time())
    insert_key(now + 3600, pem.decode())  # valid key
    insert_key(now - 60, expired_pem.decode())  # expired key
conn.close()

def int_to_base64(value):
    value_hex = format(value, 'x')
    if len(value_hex) % 2 == 1:
        value_hex = '0' + value_hex
    value_bytes = bytes.fromhex(value_hex)
    encoded = base64.urlsafe_b64encode(value_bytes).rstrip(b'=')
    return encoded.decode('utf-8')

# --- Test handler class loading ---
print("[DEBUG] Testing handler instantiation...")
try:
    _ = BaseHTTPRequestHandler
    print("[DEBUG] Handler base class loaded successfully.")
except Exception as e:
    print("[FATAL] Handler base class failed:", e)


# --- HTTP Request Handler ---
class MyServer(BaseHTTPRequestHandler):
    def send_405(self):
        self.send_response(405)
        self.end_headers()

    def do_GET(self):
        print(f"[DEBUG] Received GET request for: {self.path}")
        if self.path == "/.well-known/jwks.json":
            try:
                print("[DEBUG] Handling JWKS request...")
                self.send_response(200)
                self.send_header("Content-type", "application/json")
                self.end_headers()

                rows = get_keys(expired=False)
                jwks_list = []

                for kid, key_pem, exp in rows:
                    try:
                        private_key = serialization.load_pem_private_key(
                            key_pem.encode(),
                            password=None
                        )
                        public_key = private_key.public_key()
                        numbers = public_key.public_numbers()

                        jwks_list.append({
                            "alg": "RS256",
                            "kty": "RSA",
                            "use": "sig",
                            "kid": str(kid),
                            "n": int_to_base64(numbers.n),
                            "e": int_to_base64(numbers.e)
                        })
                    except Exception as inner_err:
                        print(f"[ERROR] Could not process key {kid}: {inner_err}")

                print(f"[INFO] Built {len(jwks_list)} JWKS keys.")
                self.wfile.write(json.dumps({"keys": jwks_list}).encode())
                print(f"[INFO] JWKS response sent successfully.")

            except Exception as e:
                print(f"[FATAL ERROR in do_GET] {e}")
                self.send_response(500)
                self.end_headers()
                self.wfile.write(f"Server error: {e}".encode())
            return

        print("[DEBUG] GET request path not recognized. Sending 405.")
        self.send_405()

    def do_POST(self):
        print(f"[DEBUG] Received POST request for: {self.path}")
        try:
            parsed_path = urlparse(self.path)
            params = parse_qs(parsed_path.query)
            if parsed_path.path == "/auth":
                expired = 'expired' in params
                rows = get_keys(expired)
                if not rows:
                    self.send_response(503)
                    self.end_headers()
                    self.wfile.write(b"No keys found")
                    return

                kid, key_pem, exp = rows[0]
                private_key = serialization.load_pem_private_key(key_pem.encode(), password=None)

                headers = {"kid": str(kid)}
                token_payload = {
                    "user": "username",
                    "exp": datetime.datetime.utcnow() + datetime.timedelta(minutes=10)
                }

                if expired:
                    token_payload["exp"] = datetime.datetime.utcnow() - datetime.timedelta(minutes=10)

                encoded_jwt = jwt.encode(token_payload, private_key, algorithm="RS256", headers=headers)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(encoded_jwt.encode())
                print(f"[INFO] JWT issued for key {kid}")
                return

            print("[DEBUG] POST path not recognized. Sending 405.")
            self.send_405()

        except Exception as e:
            print(f"[FATAL ERROR in do_POST] {e}")
            self.send_response(500)
            self.end_headers()
            self.wfile.write(f"Server error: {e}".encode())


# --- Server Start ---
print("[DEBUG] Creating HTTPServer instance...")
try:
    webServer = HTTPServer((hostName, serverPort), MyServer)
    print("[DEBUG] HTTPServer created successfully.")
    print(f"Server started at http://{hostName}:{serverPort}")
    webServer.serve_forever()
except KeyboardInterrupt:
    print("Server stopped by user.")
except Exception as e:
    print("[FATAL ERROR during server startup]", e)
finally:
    if 'webServer' in locals():
        webServer.server_close()
        print("Server stopped.")