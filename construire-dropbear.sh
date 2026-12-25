#!/bin/sh
# construire-dropbear.sh — (re)compile le serveur SSH embarque dans deco-acces.sh et l'y replace.
#
# Le dropbear du Deco n'accorde aucun shell ; « deco-acces.sh --shell » en lance un complet. Ce script le
# compile depuis les sources officielles (github.com/mkj/dropbear, etiquette ci-dessous), en statique (musl)
# pour l'ARM 64 bits du Deco, sans mot de passe (cle seule), puis remplace la charge a la fin de
# deco-acces.sh. Il faut Docker. A relancer seulement pour changer de version de dropbear.
set -eu
ETIQUETTE="${1:-DROPBEAR_2025.88}"
ICI=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
cat > "$T/compiler.sh" <<'C'
set -e
apk add --no-cache build-base git linux-headers >/dev/null
cd /tmp && git clone -q --depth 1 --branch "$ETIQUETTE" https://github.com/mkj/dropbear.git && cd dropbear
git log -1 --format='source : commit %H du %ad' --date=short
cat > localoptions.h <<'O'
#define DROPBEAR_X11FWD 0
#define DROPBEAR_SVR_AGENTFWD 0
#define DROPBEAR_CLI_AGENTFWD 0
#define DROPBEAR_SVR_PASSWORD_AUTH 0
#define DROPBEAR_SVR_PAM_AUTH 0
#define DROPBEAR_DSS 0
#define DROPBEAR_SFTPSERVER 0
#define INETD_MODE 0
#define DROPBEAR_REEXEC 0
#define DO_MOTD 0
#define DEFAULT_PATH "/usr/sbin:/usr/bin:/sbin:/bin"
#define DEFAULT_ROOT_PATH "/usr/sbin:/usr/bin:/sbin:/bin"
O
./configure --enable-static --disable-zlib --disable-pam --disable-lastlog --disable-utmp --disable-utmpx \
    --disable-wtmp --disable-wtmpx >/dev/null
make -j4 PROGRAMS="dropbear" >/dev/null 2>/tmp/make.err || { tail -20 /tmp/make.err; exit 1; }
strip dropbear && cp dropbear /out/dropbear-aarch64
C
docker run --rm --platform linux/arm64 -e ETIQUETTE="$ETIQUETTE" -v "$T":/out alpine:3.20 sh /out/compiler.sh
python3 - "$ICI/deco-acces.sh" "$T/dropbear-aarch64" "${ETIQUETTE#DROPBEAR_}" <<'P'
import base64, gzip, hashlib, sys, textwrap
script, binaire, version = sys.argv[1:4]
brut = open(binaire, "rb").read()
texte = open(script).read()
coupe = texte.find("\n# ---8<--- charge ")
if coupe >= 0:
    texte = texte[:coupe + 1]
charge = base64.b64encode(gzip.compress(brut, 9, mtime=0)).decode()
texte = texte.rstrip("\n") + "\n# ---8<--- charge dropbear-aarch64 %s sha256=%s\n" % (version, hashlib.sha256(brut).hexdigest())
texte += "\n".join("#" + l for l in textwrap.wrap(charge, 100)) + "\n"
open(script, "w").write(texte)
print("charge replacee : dropbear %s, %d octets, sha256 %s" % (version, len(brut), hashlib.sha256(brut).hexdigest()))
P
