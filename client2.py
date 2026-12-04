"""
Client 2 - IoT Monitoring Center
Listens for the Server, recomputes Parity, 2D Parity and Internet Checksum on
the received DATA, compares with the transmitted control info and prints
the result of each method separately.

Start this FIRST (the Server connects to it).
"""
import socket
import sys

HOST = "0.0.0.0"
PORT = 6000  # Server -> Client 2


# ---------------------------------------------------------------------------
# Error detection methods (identical to Client 1)
# ---------------------------------------------------------------------------
def to_bits(data: bytes) -> str:
    return "".join(f"{b:08b}" for b in data)


def parity_bit(data: bytes) -> int:
    return to_bits(data).count("1") % 2


def parity_2d(data: bytes) -> str:
    rows = [f"{b:08b}" for b in data]
    row_par = "".join(str(r.count("1") % 2) for r in rows)
    col_par = "".join(str(sum(int(r[c]) for r in rows) % 2) for c in range(8))
    return f"{row_par}_{col_par}"


def internet_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def checksum_verify_sum(data: bytes, received_checksum: int) -> int:
    """Receiver check: sum of all words + checksum must be 0xFFFF."""
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
        total = (total & 0xFFFF) + (total >> 16)
    total += received_checksum
    total = (total & 0xFFFF) + (total >> 16)
    return total


# ---------------------------------------------------------------------------
def parse_control(control: str) -> dict:
    out = {}
    for item in control.split(";"):
        if ":" in item:
            k, v = item.split(":", 1)
            out[k] = v
    return out


def locate_2d_error(sent: str, calc: str):
    """If exactly one row and one column parity differ, return (byte, bit)."""
    try:
        sr, sc = sent.split("_")
        cr, cc = calc.split("_")
    except ValueError:
        return None
    if len(sr) != len(cr):
        return None  # length changed: frame mismatch
    bad_rows = [i for i in range(len(sr)) if sr[i] != cr[i]]
    bad_cols = [i for i in range(len(sc)) if sc[i] != cc[i]]
    if len(bad_rows) == 1 and len(bad_cols) == 1:
        return bad_rows[0], bad_cols[0]
    return None


def analyze(packet: str) -> None:
    parts = packet.split("|")
    if len(parts) != 3:
        print(f"[!] Malformed packet: {packet!r}")
        return
    sensor_id, data_str, control = parts
    data = data_str.encode("ascii", errors="replace")
    ctl = parse_control(control)

    print("\n" + "=" * 72)
    print(f"Sensor ID     : {sensor_id}")
    print(f"Received Data : {data_str}")
    print(f"Control Info  : {control}")
    print("-" * 72)

    results = []

    # --- Parity ---
    sent_p = ctl.get("PARITY", "?")
    calc_p = parity_bit(data)
    ones = to_bits(data).count("1")
    print(f"Parity   : received data has {ones} ones -> calculated parity = {calc_p}, transmitted = {sent_p}")
    results.append(("Parity Bit (even)", str(calc_p) == sent_p, f"calc={calc_p} sent={sent_p}"))

    # --- 2D Parity ---
    sent_2d = ctl.get("2DPARITY", "?")
    calc_2d = parity_2d(data)
    print(f"2D Parity: calculated = {calc_2d}")
    print(f"           transmitted = {sent_2d}")
    ok_2d = calc_2d == sent_2d
    note_2d = "match"
    if not ok_2d:
        if len(calc_2d.split("_")[0]) != len(sent_2d.split("_")[0]):
            note_2d = "length/frame mismatch"
        else:
            loc = locate_2d_error(sent_2d, calc_2d)
            note_2d = (f"single-bit error located: byte {loc[0]}, bit column {loc[1]}"
                       if loc else "row/column parity mismatch")
    results.append(("2D Parity", ok_2d, note_2d))

    # --- Internet Checksum ---
    sent_cs = ctl.get("CHECKSUM", "?")
    calc_cs = internet_checksum(data)
    try:
        verify = checksum_verify_sum(data, int(sent_cs, 16))
        ok_cs = verify == 0xFFFF
        print(f"Checksum : recalculated = {calc_cs:04X}, transmitted = {sent_cs}, "
              f"words + transmitted checksum = {verify:04X} (valid if FFFF)")
    except ValueError:
        ok_cs = False
        print(f"Checksum : bad transmitted value {sent_cs!r}")
    results.append(("Internet Checksum", ok_cs, f"calc={calc_cs:04X} sent={sent_cs}"))

    # --- Result table ---
    print("-" * 72)
    print(f"| {'Error Detection Method':<24} | {'Status':<16} | Detail")
    print(f"|{'-' * 26}|{'-' * 18}|{'-' * 26}")
    for name, ok, detail in results:
        status = "DATA OK" if ok else "DATA CORRUPTED"
        print(f"| {name:<24} | {status:<16} | {detail}")
    if all(r[1] for r in results):
        print("\n=> All methods report DATA OK (either no error, or an error none of them can detect).")
    else:
        print(f"\n=> ERROR DETECTED by {sum(not r[1] for r in results)} of 3 methods.")
    print("=" * 72)


def main() -> None:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else PORT
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, port))
    srv.listen(1)
    print(f"[Client 2] Monitoring center waiting for Server on port {port} ...")
    conn, addr = srv.accept()
    print(f"[Client 2] Server connected from {addr}")

    buf = b""
    try:
        while True:
            chunk = conn.recv(4096)
            if not chunk:
                break
            buf += chunk
            while b"\n" in buf:  # framing: one message per '\n'
                line, buf = buf.split(b"\n", 1)
                analyze(line.decode("ascii", errors="replace"))
    except KeyboardInterrupt:
        pass
    finally:
        conn.close()
        srv.close()
        print("[Client 2] Connection closed.")


if __name__ == "__main__":
    main()