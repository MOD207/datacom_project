"""
Server - IoT Gateway and Data Corruptor
Receives packets from Client 1, corrupts ONLY the DATA field (chosen mode),
and forwards the packet to Client 2 with the ORIGINAL control information.

Start order: Client 2, then Server, then Client 1.
Connections:  Client 1 --> Server (listens on 5000)
              Server  --> Client 2 (connects to 6000)
"""
import argparse
import random
import socket
import sys
from datetime import datetime

LISTEN_PORT = 5001          # Client 1 -> Server
CLIENT2_HOST = "127.0.0.1"
CLIENT2_PORT = 6000         # Server -> Client 2
LOG_FILE = "server_log.txt"

MODES = {
    "0": "none",
    "1": "bitflip",
    "2": "subst",
    "3": "multi",
}
MODE_NAMES = {
    "none": "No Error",
    "bitflip": "Bit Flip",
    "subst": "Character Substitution",
    "multi": "Multiple Bit Flips",
}


def is_safe(b: int) -> bool:
    """Printable ASCII that cannot break our framing ('|' and '\\n' are delimiters)."""
    return 0x20 <= b <= 0x7E and b != ord("|")


# ---------------------------------------------------------------------------
# Error injection methods (operate on bytes of the DATA field only)
# ---------------------------------------------------------------------------
def bit_flip(data: bytes):
    """Flip one random bit. Re-roll if the result would be unprintable or a delimiter."""
    while True:
        i = random.randrange(len(data))
        bit = random.randrange(7)  # low 7 bits keep it ASCII
        new = data[i] ^ (1 << bit)
        if is_safe(new):
            out = bytearray(data)
            out[i] = new
            return bytes(out), f"flipped bit {bit} of byte {i}: {chr(data[i])!r} -> {chr(new)!r}"


def char_substitution(data: bytes):
    """Replace one random character with a different one."""
    i = random.randrange(len(data))
    candidates = [b for b in range(0x20, 0x7F) if is_safe(b) and b != data[i]]
    new = random.choice(candidates)
    out = bytearray(data)
    out[i] = new
    return bytes(out), f"substituted byte {i}: {chr(data[i])!r} -> {chr(new)!r}"


def multiple_bit_flips(data: bytes, n: int):
    """Flip n bits at n different (byte, bit) positions."""
    out = bytearray(data)
    n = max(2, n)
    for _ in range(1000):  # retry until a valid set of positions is found
        positions = random.sample([(i, b) for i in range(len(data)) for b in range(7)], n)
        trial = bytearray(data)
        for i, b in positions:
            trial[i] ^= 1 << b
        if all(is_safe(x) for x in trial):
            out = trial
            break
    else:
        raise RuntimeError("could not find safe bit positions")
    desc = ", ".join(f"bit {b} of byte {i}" for i, b in sorted(positions))
    return bytes(out), f"flipped {n} bits ({desc}): {data.decode()!r} -> {bytes(out).decode()!r}"


def corrupt(data: bytes, mode: str, nbits):
    if mode == "none":
        return data, "no corruption applied"
    if mode == "bitflip":
        return bit_flip(data)
    if mode == "subst":
        return char_substitution(data)
    if mode == "multi":
        n = nbits if nbits else random.randint(2, 4)
        return multiple_bit_flips(data, n)
    raise ValueError(mode)


# ---------------------------------------------------------------------------
def log(msg: str) -> None:
    line = f"[{datetime.now().strftime('%H:%M:%S')}] {msg}"
    print(line)
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def choose_mode() -> str:
    print("\nChoose corruption for this packet:")
    print("  0 = No Error   1 = Bit Flip   2 = Character Substitution   3 = Multiple Bit Flips")
    while True:
        c = input("mode > ").strip()
        if c in MODES:
            return MODES[c]
        print("Invalid choice.")


def recv_lines(conn: socket.socket):
    """Yield complete messages (split on '\\n') from the TCP byte stream."""
    buf = b""
    while True:
        chunk = conn.recv(4096)
        if not chunk:
            return
        buf += chunk
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            yield line


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=list(MODE_NAMES), help="fixed mode (default: ask for every packet)")
    ap.add_argument("--bits", type=int, help="number of bits for multi mode (default random 2-4)")
    ap.add_argument("--seed", type=int, help="random seed for reproducible corruption")
    ap.add_argument("--listen-port", type=int, default=LISTEN_PORT)
    ap.add_argument("--client2-host", default=CLIENT2_HOST)
    ap.add_argument("--client2-port", type=int, default=CLIENT2_PORT)
    args = ap.parse_args()
    if args.seed is not None:
        random.seed(args.seed)

    # Connection 2: Server -> Client 2
    out = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    out.connect((args.client2_host, args.client2_port))
    log(f"Connected to Client 2 at {args.client2_host}:{args.client2_port} from {out.getsockname()}")

    # Connection 1: Client 1 -> Server
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", args.listen_port))
    srv.listen(1)
    log(f"Waiting for Client 1 on port {args.listen_port} ...")
    conn, addr = srv.accept()
    log(f"Client 1 connected from {addr}")

    try:
        for raw in recv_lines(conn):
            text = raw.decode("ascii", errors="replace")
            parts = text.split("|")
            if len(parts) != 3:
                log(f"Malformed packet ignored: {text!r}")
                continue
            sensor_id, data_str, control = parts
            data = data_str.encode("ascii")

            log(f"RECEIVED from Client 1: {text}")
            mode = args.mode or choose_mode()
            new_data, desc = corrupt(data, mode, args.bits)

            log(f"ERROR TYPE : {MODE_NAMES[mode]}")
            log(f"OPERATION  : {desc}")
            log(f"ORIGINAL   : {data.decode()}")
            log(f"CORRUPTED  : {new_data.decode()}")

            # control info is forwarded unchanged
            fwd = f"{sensor_id}|{new_data.decode()}|{control}\n"
            out.sendall(fwd.encode("ascii"))
            log(f"FORWARDED to Client 2: {fwd.strip()}\n")
    except KeyboardInterrupt:
        pass
    finally:
        log("Client 1 disconnected, shutting down.")
        conn.close()
        out.close()
        srv.close()


if __name__ == "__main__":
    main()