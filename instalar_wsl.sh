#!/usr/bin/env bash
# Prepara Keres en WSL 2 (Kali o Debian): Python, Chromium, Nmap y gowitness.
# Uso, desde la carpeta del proyecto:  bash instalar_wsl.sh
# Usa sudo solo para apt. gowitness lo descarga y verifica `python3 -m keres instalar`.
set -eu

cd "$(dirname "$0")"

falta=()
avisos=()

if ! grep -qi microsoft /proc/version 2>/dev/null; then
    avisos+=("Esto no parece WSL. El script sirve igual en Kali/Debian nativo.")
fi

[ -r /etc/os-release ] && . /etc/os-release
distro="${ID:-desconocida}"

if ! command -v apt-get >/dev/null 2>&1; then
    echo "No hay apt-get: instala a mano python3 (>=3.12), chromium y nmap." >&2
    exit 1
fi

if ! command -v python3 >/dev/null 2>&1 \
    || ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 12))'; then
    falta+=(python3)
fi

if [ "$distro" = "ubuntu" ]; then
    # En Ubuntu el paquete chromium es un stub de snap que no funciona bien en WSL.
    avisos+=("Ubuntu: no instalo Chromium (su paquete es de snap). Usa Kali/Debian, o instala un Chromium real y arranca con --chrome RUTA.")
elif ! command -v chromium >/dev/null 2>&1 \
    && ! command -v chromium-browser >/dev/null 2>&1 \
    && ! command -v google-chrome >/dev/null 2>&1; then
    falta+=(chromium)
fi

command -v nmap >/dev/null 2>&1 || falta+=(nmap)

if [ "${#falta[@]}" -gt 0 ]; then
    echo "Se instalarán con apt: ${falta[*]}"
    sudo=""
    [ "$(id -u)" -eq 0 ] || sudo="sudo"
    $sudo apt-get update
    $sudo apt-get install -y "${falta[@]}"
else
    echo "Python, navegador y Nmap ya estaban instalados."
fi

if ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 12))'; then
    echo "Tras instalar, python3 sigue por debajo de 3.12 ($(python3 --version 2>&1)). Actualiza la distro." >&2
    exit 1
fi

python3 -m keres instalar

echo
echo "Listo. Arranca el portal con:  python3 -m keres"
echo "Se abre en http://127.0.0.1:8787 (navegador de Windows)."
for aviso in "${avisos[@]+"${avisos[@]}"}"; do
    echo "Aviso: $aviso"
done
