import argparse
import base64
import json
import sqlite3

from Crypto.Cipher import AES
from impacket.dpapi import MasterKeyFile, MasterKey, DPAPI_BLOB, deriveKeysFromUser


def unlock_masterkey(path, sid, password):
    data = open(path, "rb").read()
    mkf = MasterKeyFile(data)
    off = len(mkf)
    mk = MasterKey(data[off:off + mkf["MasterKeyLen"]])
    for key in deriveKeysFromUser(sid, password):
        decrypted = mk.decrypt(key)
        if decrypted:
            return decrypted
    raise SystemExit("master key decryption failed — wrong password or SID")


def chrome_aes_key(local_state, masterkey):
    state = json.load(open(local_state))
    blob = base64.b64decode(state["os_crypt"]["encrypted_key"])[5:]
    return DPAPI_BLOB(blob).decrypt(masterkey)


def decrypt_logins(login_data, aes_key):
    con = sqlite3.connect(login_data)
    out = []
    for url, user, blob in con.execute(
        "select origin_url, username_value, password_value from logins"
    ):
        if blob[:3] != b"v10":
            continue
        nonce, ct, tag = blob[3:15], blob[15:-16], blob[-16:]
        pw = AES.new(aes_key, AES.MODE_GCM, nonce=nonce).decrypt_and_verify(ct, tag)
        out.append((url, user, pw.decode(errors="replace")))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--masterkey", required=True)
    ap.add_argument("--sid", required=True)
    ap.add_argument("--password", required=True)
    ap.add_argument("--local-state", required=True)
    ap.add_argument("--login-data", required=True)
    args = ap.parse_args()

    mk = unlock_masterkey(args.masterkey, args.sid, args.password)
    aes = chrome_aes_key(args.local_state, mk)
    for url, user, pw in decrypt_logins(args.login_data, aes):
        print(f"{url}\t{user} : {pw}")


if __name__ == "__main__":
    main()
