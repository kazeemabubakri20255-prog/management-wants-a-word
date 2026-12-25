# Management Wants a Word — DFIR Walkthrough

A disk-triage forensics challenge. A workstation belonging to a user, `vera`, was
collected with [KAPE](https://ericzimmerman.github.io/KapeDocs/). The job is to
figure out what she was hiding and recover it.

No packet capture here — just Windows registry hives and a Chrome profile. The
whole case is a chain of locks, where each key you recover opens the next one.

> Answers and the flag are hidden in spoiler blocks. Work it yourself first;
> expand only when you want to check.

## Evidence

```
KAPE/C/
├── Windows/System32/config/          SAM, SYSTEM, SECURITY, SOFTWARE (+logs)
└── Users/vera/
    ├── Documents/backup              100 MB, no header, max entropy
    ├── AppData/Roaming/.../Protect/  DPAPI master key
    └── AppData/Local/Google/Chrome For Testing/User Data/
        ├── Local State               DPAPI-wrapped AES key
        └── Default/Login Data        AES-GCM encrypted saved password
```

## The chain

```
vera's Windows password  (SAM hash → cracked)
   └─ unlocks her DPAPI master key
        └─ decrypts Chrome's AES key   (Local State)
             └─ decrypts the saved vault password   (Login Data)
                  └─ opens the VeraCrypt container   (backup)
                       └─ hidden documents + flag
```

## Walkthrough

### 1. Read the container for what it is

`Users/vera/Documents/backup` is exactly 104,857,600 bytes, has no file header,
and its byte entropy is ~7.9998/8 — effectively pure randomness. That is what a
fully encrypted blob looks like. The account name `vera` and a Chrome entry named
`VeraSecretVault` both point at **VeraCrypt**. The password has to come from
somewhere on disk.

### 2. Pull the local hashes

```bash
secretsdump.py -sam SAM -system SYSTEM LOCAL
```

<details><summary>vera's NTLM hash</summary>

```
1241186a4aac4f34f4bf7ace71b396a8
```
(same hash as the local Administrator — shared password)
</details>

### 3. Crack it

DPAPI on a **local** account is sealed with the plaintext password, not the hash,
so the hash alone is not enough.

```bash
python3 scripts/crack_nt.py 1241186a4aac4f34f4bf7ace71b396a8 rockyou.txt
```

<details><summary>vera's password</summary>

```
minivera
```
</details>

### 4. Walk DPAPI → Chrome

Chrome (v80+) encrypts saved passwords with AES-GCM. That AES key lives in
`Local State`, wrapped by DPAPI, which is in turn sealed by vera's login password.
One script does the whole descent:

```bash
python3 scripts/chrome_dpapi.py \
  --masterkey "AppData/Roaming/Microsoft/Protect/<SID>/<guid>" \
  --sid "S-1-5-21-2529683458-431225740-1723070931-1000" \
  --password minivera \
  --local-state "AppData/Local/.../User Data/Local State" \
  --login-data  "AppData/Local/.../User Data/Default/Login Data"
```

<details><summary>Recovered saved credential</summary>

```
http://bytelotus.thm:8080/   VeraSecretVault : Wh4t1sV3raD0inG0nTh1sH0st
```
</details>

### 5. Open the container

That password is the VeraCrypt passphrase. The volume is AES-XTS, PBKDF2-HMAC-
SHA512, 500,000 iterations. `cryptsetup --type tcrypt --veracrypt` works if your
kernel exposes the crypto API; the script here does it in userspace so it runs
anywhere:

```bash
python3 scripts/veracrypt_decrypt.py backup minivera_vault.img "Wh4t1sV3raD0inG0nTh1sH0st"
MTOOLS_SKIP_CHECK=1 mdir -i minivera_vault.img -b -/ ::
MTOOLS_SKIP_CHECK=1 mcopy -i minivera_vault.img -s -n ::/secret_financial_documents .
```

<details><summary>Contents</summary>

```
secret_financial_documents/
├── important_invoice_byte_lotus.pdf
└── transactions_q3.csv
```
The flag is printed as the first line item on the invoice.
</details>

<details><summary>Flag</summary>

```
THM{1t_w4s_V3r4_A11_Al0ng?!}
```
</details>

## Takeaway

Browser-saved passwords inherit the security of the Windows account and nothing
more. Anyone who recovers the login password — or an admin who resets it — can
unwind the entire DPAPI chain and read every stored credential. That is exactly
how the container got opened here. Anything that matters belongs in a password
manager with its own master secret, kept out of the browser store.

## Tools

`impacket` (secretsdump, dpapi), `pycryptodome`, `cryptography`, `mtools`.
