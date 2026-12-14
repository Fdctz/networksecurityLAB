import socket
import threading

HOST = "0.0.0.0"
PORT = 9001

store = {}
lock = threading.Lock()


def respond(raw: str) -> str:
    if raw == "PING":
        return "PONG"

    if raw.startswith("ECHO "):
        return raw[5:]

    if raw.startswith("SET "):
        resto = raw[4:]
        if " " not in resto:
            return "ERR"
        key, valore = resto.split(" ", 1)
        if not key or not valore:
            return "ERR"
        with lock:
            store[key] = valore
        return "OK"

    if raw.startswith("GET "):
        key = raw[4:]
        if not key or " " in key:
            return "ERR"
        with lock:
            return store.get(key, "NOT_FOUND")

    return "ERR"


def manage_client(conn: socket.socket):
    with conn, conn.makefile("r", encoding="ascii", newline="\n") as ingresso:
        for raw in ingresso:
            raw = raw.rstrip("\r\n")
            uscita = respond(raw)
            conn.sendall((uscita + "\n").encode("ascii"))


def start_server():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((HOST, PORT))
        server.listen()

        while True:
            conn, _ = server.accept()
            threading.Thread(target=manage_client, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    start_server()