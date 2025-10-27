from http.server import BaseHTTPRequestHandler, HTTPServer

class SimpleHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        print(f"[DEBUG] Got GET request for {self.path}")
        self.send_response(200)
        self.send_header("Content-type", "text/plain")
        self.end_headers()
        self.wfile.write(b"Hello world\n")

host = "127.0.0.1"
port = 9000

print("[DEBUG] Starting simple test server...")
webServer = HTTPServer((host, port), SimpleHandler)
print(f"[DEBUG] Server running at http://{host}:{port}")
webServer.serve_forever()