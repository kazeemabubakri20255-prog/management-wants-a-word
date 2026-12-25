import sys
from Crypto.Hash import MD4


def nt(password):
    return MD4.new(password.encode("utf-16-le")).hexdigest()


def main():
    if len(sys.argv) != 3:
        sys.exit(f"usage: {sys.argv[0]} <nt_hash> <wordlist>")
    target = sys.argv[1].lower()
    with open(sys.argv[2], encoding="latin-1") as f:
        for line in f:
            word = line.rstrip("\n")
            if nt(word) == target:
                print(word)
                return
    sys.exit("not found")


if __name__ == "__main__":
    main()
