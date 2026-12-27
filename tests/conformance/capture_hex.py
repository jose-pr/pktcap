"""Read and write the hexadecimal form of a conformance capture."""


def read_hex(path):
    return bytes.fromhex(path.read_text(encoding="utf-8"))


def write_hex(path, data):
    with path.open("w", encoding="utf-8", newline="") as output:
        for start in range(0, len(data), 32):
            output.write(data[start : start + 32].hex() + "\n")
