#!/usr/bin/env python3
"""
Pokemon Champions Save Decryption Tool (IL2CPP Unity)

Decrypts:
- data.bin → data.json
- ud/<sha1("Ud"+uuid)> → ud/Ud{uuid}.json
- ud/<sha1("ApiUdVersionFileParam"+uuid)> → ud/ApiUdVersionFileParam{uuid}.json
- m/<sha1("Param"+uuid)> → m/Param{uuid}.json
"""

import argparse
import hashlib
import struct
import json
import gzip
import pprint
from pathlib import Path
from base64 import b64decode

from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad


# Utils
def md5(s: str) -> str:
    return hashlib.md5(s.encode()).hexdigest().lower()

def sha1(s: str) -> str:
    return hashlib.sha1(s.encode()).hexdigest().lower()

def save_json(text: str, path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)

    parsed = json.loads(text)
    with open(path, "w", encoding="utf-8") as f:
        #json.dump(parsed, f, indent="\t", ensure_ascii=False)
        f.write(pprint.pformat(parsed, width=310, sort_dicts=False).replace("'", '"').replace(": None", ": null"))


# Global save data file (data.bin)
def il2cpp_hash(s: str) -> int:
    units = list(struct.unpack("<" + "H" * len(s), s.encode("utf-16-le")))
    units.append(0)

    if units[0] == 0:
        return 0x162A16FE

    h1 = h2 = 0x1505
    i = 0

    while True:
        h1 = (h1 * 33 ^ units[i]) & 0xFFFFFFFF
        i += 1
        if units[i] == 0:
            break

        h2 = (h2 * 33 ^ units[i]) & 0xFFFFFFFF
        i += 1
        if units[i] == 0:
            break

    result = (h1 + h2 * 0x5D588B65) & 0xFFFFFFFF
    return result - 0x100000000 if result >= 0x80000000 else result

def derive_data_key_iv(identifier: str):
    platform_code = 1
    salt = "AP*OIjg3ioW)3t-2"

    h = il2cpp_hash(identifier)

    def build(sep):
        return f"{platform_code}9999{sep}{h}{salt}"

    key = md5(build("#"))
    iv = md5(build("&"))[:16]

    return key.encode(), iv.encode()

def decrypt_data_bin(path: Path, identifier: str):
    key, iv = derive_data_key_iv(identifier)

    raw = path.read_text().strip()
    ciphertext = b64decode(raw)

    plaintext = unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(ciphertext), 16)
    return plaintext.decode("utf-8")


# Player-specific save files (ud and message cache)
def derive_playerdata_key_iv(identifier: str, version: int):
    s = identifier + str(version) if version >= 0 else identifier
    n = len(identifier)

    part1 = s[: n // 2]
    part2 = s[n // 2 :]
    part3 = s[n // 4 : n // 4 + n // 2]

    key = bytes.fromhex(md5(part1) + md5(part2))
    iv = bytes.fromhex(md5(part3))

    return key, iv

def decrypt_aes_gzip(data: bytes, key: bytes, iv: bytes) -> str:
    cipher = AES.new(key, AES.MODE_CBC, iv)
    decrypted = cipher.decrypt(data)
    unpadded = unpad(decrypted, 16)
    decompressed = gzip.decompress(unpadded)
    return decompressed.decode("utf-8")


# Main decryption code
def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("input_dir")
    parser.add_argument("output_dir", nargs="?", default=None)
    args = parser.parse_args()

    input_dir = Path(args.input_dir)

    output_dir = Path(args.output_dir) if args.output_dir else Path(f"{input_dir.name}_decrypted")

    ud_dir = input_dir / "ud"
    m_dir = input_dir / "m"

    # --- data.bin ---
    print("[*] Decrypting data.bin")
    savedata_logical_name = "SaveData"
    text = decrypt_data_bin(input_dir / "data.bin", savedata_logical_name)

    save_json(text, output_dir / (savedata_logical_name + ".json"))

    data = json.loads(text)
    print(f"[*] Found {len(data)} player entries")

    # --- per player ---
    for i, entry in enumerate(data):
        uuid = entry["PlayerData"]["Uuid"]
        print(f"\n[*] UUID: {uuid}")

        ud_key, ud_iv = derive_playerdata_key_iv(uuid, -1)
        cache_key, cache_iv = derive_playerdata_key_iv(uuid, 1)

        ud_metadata_filename = "ApiUdVersionFileParam" + uuid
        ud_filename = "Ud" + uuid
        message_cache_filename = "Param" + uuid

        # --- UD Metadata ---
        meta_path = ud_dir / sha1(ud_metadata_filename)

        print("    [>] UD Metadata")
        meta_text = decrypt_aes_gzip(meta_path.read_bytes(), ud_key, ud_iv)
        save_json(meta_text, output_dir / "ud" / (ud_metadata_filename + ".json"))

        # --- UD ---
        ud_path = ud_dir / sha1(ud_filename)

        print("    [>] UD")
        ud_text = decrypt_aes_gzip(ud_path.read_bytes(), ud_key, ud_iv)
        save_json(ud_text, output_dir / "ud" / (ud_filename + ".json"))

        # --- Message cache ---
        cache_path = m_dir / sha1(message_cache_filename)

        print("    [>] Message cache")
        cache_text = decrypt_aes_gzip(cache_path.read_bytes(), cache_key, cache_iv)
        save_json(cache_text, output_dir / "m" / (message_cache_filename + ".json"))


if __name__ == "__main__":
    main()