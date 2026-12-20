"""HTTPS file server for the staging repository of test/opnsense/real-vm.sh.

Runs on the OPNsense VM, bound to 127.0.0.1:8443 only, serving DIR (a
symbolic link the test switches from the V1 to the V2 repository: it is
resolved on every request).

    python3 real-vm-https.py DIR KEY CERT
"""
import functools
import http.server
import ssl
import sys

root, key, cert = sys.argv[1:4]
handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=root)
httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 8443), handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
httpd.serve_forever()
