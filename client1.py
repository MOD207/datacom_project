"""
Client 1 - IoT Sensor Node
Generates sensor data, computes 3 control values (Parity, 2D Parity,
Internet Checksum) and sends one combined packet to the Server over TCP.

Packet: SENSOR_ID|DATA|PARITY:p;2DPARITY:rows_cols;CHECKSUM:XXXX\n
"""
import random
import socket
import sys

SENSOR_ID = "SENSOR01"
HOST = "127.0.0.1"
PORT = 5001  # Server listens here (Client 1 -> Server)


# ---------------------------------------------------------------------------
# Error detection methods (Client 2 uses the same functions)
# ---------------------------------------------------------------------------
def to_bits(data: bytes) -> str:
    """Binary string of the data, 8 bits per byte."""
    return "".join(f"{b:08b}" for b in data)


def parity_bit(data: bytes) -> int:
    """Even parity: bit chosen so the total number of 1s (data + parity) is even."""
    return to_bits(data).count("1") % 2


def parity_2d(data: bytes) -> str:
    """
    2D parity: each byte is a row of 8 bits.
    Row parity = 1 bit per byte, column parity = 1 bit per bit position.
    Returned as 'rowbits_colbits'.
    """
    rows = [f"{b:08b}" for b in data]
    row_par = "".join(str(r.count("1") % 2) for r in rows)
    col_par = "".join(str(sum(int(r[c]) for r in rows) % 2) for c in range(8))
    return f"{row_par}_{col_par}"


def internet_checksum(data: bytes) -> int:
    """16-bit one's complement sum of 16-bit words, then inverted."""
    if len(data) % 2:
        data += b"\x00"  # pad odd length
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
        total = (total & 0xFFFF) + (total >> 16)  # wrap the carry back in
    return ~total & 0xFFFF


def build_control_info(data: bytes) -> str:
    return (
        f"PARITY:{parity_bit(data)};"
        f"2DPARITY:{parity_2d(data)};"
        f"CHECKSUM:{internet_checksum(data):04X}"
    )


# ---------------------------------------------------------------------------
# Sensor data
# ---------------------------------------------------------------------------
def random_sensor_data() -> str:
    temp = round(random.uniform(15, 40), 1)
    hum = random.randint(20, 90)
    air = random.randint(10, 150)
    return f"TEMP={temp};HUM={hum};AIR={air}"


def show_calculation(data: bytes, control: str) -> None:
    print("\n--- Sender-side calculation ---")
    print(f"Data     : {data.decode()}")
    print(f"Bits     : {to_bits(data)}")
    print(f"Parity   : {to_bits(data).count('1')} ones -> even parity bit = {parity_bit(data)}")
    print(f"2D Parity: {parity_2d(data)}  (row bits _ column bits)")
    words = data + (b"\x00" if len(data) % 2 else b"")
    print("Checksum : words = " + " ".join(f"{(words[i] << 8) | words[i+1]:04X}" for i in range(0, len(words), 2)))
    print(f"           checksum = {internet_checksum(data):04X}")
    print(f"Control  : {control}")


def send_packet(sock: socket.socket, data_str: str) -> None:
    data = data_str.encode("ascii")
    control = build_control_info(data)
    show_calculation(data, control)
    packet = f"{SENSOR_ID}|{data_str}|{control}\n"
    sock.sendall(packet.encode("ascii"))  # '\n' = message framing
    print(f"\n[SENT] {packet.strip()}\n")


def main() -> None:
    host = sys.argv[1] if len(sys.argv) > 1 else HOST
    port = int(sys.argv[2]) if len(sys.argv) > 2 else PORT

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((host, port))
    print(f"[Client 1] Connected to Server {host}:{port} from {sock.getsockname()}")

    last = None
    try:
        while True:
            cmd = input("[Enter]=new random data | r=resend last | m=manual | q=quit > ").strip().lower()
            if cmd == "q":
                break
            if cmd == "r":
                if last is None:
                    print("Nothing sent yet.")
                    continue
                data_str = last
            elif cmd == "m":
                data_str = input("Enter data (e.g. TEMP=28.5;HUM=65;AIR=42): ").strip()
                if not data_str or not data_str.isascii() or "|" in data_str or "\n" in data_str:
                    print("Invalid: use plain ASCII without '|' or newlines.")
                    continue
            else:
                data_str = random_sensor_data()
            last = data_str
            send_packet(sock, data_str)
    finally:
        sock.close()
        print("[Client 1] Connection closed.")


if __name__ == "__main__":
    main()