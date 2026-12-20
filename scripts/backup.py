#!/usr/bin/env python3
"""Backup seguro e versionado do banco KeePassXC via rclone crypt.

Este script utiliza apenas a biblioteca padrão do Python 3 e funciona de forma
cross-platform (Windows 11, CachyOS Linux, Fedora Workstation) a partir de um
volume VeraCrypt montado.

Estrutura esperada dentro do volume VeraCrypt:
    <RAIZ_DO_VOLUME>/Senhas.kdbx
    <RAIZ_DO_VOLUME>/config/rclone.conf
    <RAIZ_DO_VOLUME>/config/lineage.json  (criado automaticamente ao restaurar)

Configuração opcional por máquina (fora do pendrive):
    Linux  : ~/.config/keepass-backup/config.json (ou $XDG_CONFIG_HOME)
    Windows: %APPDATA%\\keepass-backup\\config.json

No Linux, o diretório padrão do volume é '/media/veracrypt1'. Caso ainda não
esteja montado, o script verifica se há pendrive/dispositivo USB conectado,
exibe os dispositivos do usbguard se necessário e pergunta qual volume montar
via VeraCrypt.

Destinos no remote criptografado (padrão: gdrive_crypt:):
    gdrive_crypt:historico/Senhas_YYYY-MM-DD_HHMMSS[_<maquina>][__from_<origem>].kdbx
    gdrive_crypt:latest/Senhas.kdbx
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

# Constantes padrão
DEFAULT_LINUX_MOUNT_POINT = Path("/media/veracrypt1")
DEFAULT_DB_FILENAME = "Senhas.kdbx"
DEFAULT_REMOTE = "gdrive_crypt"
HISTORICO_DIR = "historico"
LATEST_DIR = "latest"
HASH_CHUNK_SIZE = 65536  # 64 KiB
DEFAULT_LIST_LIMIT = 20
LINEAGE_FILENAME = "lineage.json"
MACHINE_CONFIG_APP_DIR = "keepass-backup"
MACHINE_CONFIG_FILENAME = "config.json"

# Extensões proibidas por segurança (nunca enviar keyfiles ou configs à nuvem)
FORBIDDEN_SUFFIXES = {".keyx", ".key", ".conf", ".cfg", ".ini", ".pem", ".lock"}
VERACRYPT_CONTAINER_SUFFIXES = {".hc", ".tc", ".vc"}

# Validação e parsing de nomes de backup / tags
MACHINE_TAG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,15}$")
BACKUP_NAME_RE = re.compile(
    r"^(?P<stem>.+?)_"
    r"(?P<ts>\d{4}-\d{2}-\d{2}_\d{6})"
    r"(?:_(?P<machine>[a-z0-9][a-z0-9-]*))?"
    r"(?:__from_(?P<origin>[a-z0-9_-]+))?"
    r"\.kdbx$",
    re.IGNORECASE,
)


def is_linux() -> bool:
    """Retorna True se o sistema operacional atual for Linux."""
    return sys.platform.startswith("linux")


def get_default_volume_root() -> Path:
    """Retorna a raiz padrão do volume VeraCrypt conforme o sistema operacional.

    - Linux: /media/veracrypt1
    - Windows / outros: diretório pai da pasta onde o script está localizado.
    """
    if is_linux():
        return DEFAULT_LINUX_MOUNT_POINT
    return Path(__file__).resolve().parent.parent


def normalize_remote(remote: str) -> str:
    """Remove ':' final excedente do nome do remote para montagem segura de caminhos."""
    cleaned = remote.strip().rstrip(":")
    if not cleaned:
        raise ValueError("O nome do remote não pode ser vazio.")
    return cleaned


def validate_machine_tag(tag: str) -> str:
    """Normaliza e valida a marca da máquina (ex.: 'fed', 'ccy', 'win')."""
    cleaned = tag.strip().lower()
    if not MACHINE_TAG_RE.match(cleaned):
        raise ValueError(
            f"Marca de máquina inválida: '{tag}'. "
            "Use de 1 a 16 caracteres contendo apenas letras minúsculas, números ou hífen "
            "(ex.: fed, ccy, win)."
        )
    return cleaned


def format_size(size_bytes: int) -> str:
    """Formata tamanho em bytes para leitura humana."""
    value = float(size_bytes)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if value < 1024.0 or unit == "GiB":
            if unit == "B":
                return f"{int(value)} {unit}"
            return f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{size_bytes} B"


def format_timestamp_id(ts_id: str) -> str:
    """Converte 'YYYY-MM-DD_HHMMSS' em 'YYYY-MM-DD HH:MM:SS' para exibição."""
    if len(ts_id) == 17 and ts_id[10] == "_":
        date_part, time_part = ts_id[:10], ts_id[11:]
        if time_part.isdigit():
            return f"{date_part} {time_part[0:2]}:{time_part[2:4]}:{time_part[4:6]}"
    return ts_id


def compute_sha256(file_path: Path) -> str:
    """Calcula o hash SHA-256 de um arquivo em blocos."""
    hasher = hashlib.sha256()
    with file_path.open("rb") as fh:
        while True:
            chunk = fh.read(HASH_CHUNK_SIZE)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


# ---------------------------------------------------------------------------
# Configuração local da máquina (marca opcional: fed, ccy, win, etc.)
# ---------------------------------------------------------------------------


def get_machine_config_path() -> Path:
    """Retorna o caminho do arquivo de configuração local desta máquina."""
    if sys.platform == "win32":
        base = os.environ.get("APPDATA")
        if base:
            return Path(base) / MACHINE_CONFIG_APP_DIR / MACHINE_CONFIG_FILENAME
    else:
        xdg = os.environ.get("XDG_CONFIG_HOME")
        if xdg:
            return Path(xdg) / MACHINE_CONFIG_APP_DIR / MACHINE_CONFIG_FILENAME
    return Path.home() / ".config" / MACHINE_CONFIG_APP_DIR / MACHINE_CONFIG_FILENAME


def load_machine_config() -> Dict[str, Any]:
    """Lê a configuração local da máquina, retornando dict vazio se não existir."""
    cfg_path = get_machine_config_path()
    if not cfg_path.is_file():
        return {}
    try:
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError) as exc:
        print(
            f"[AVISO] Não foi possível ler a configuração local '{cfg_path}': {exc}",
            file=sys.stderr,
        )
        return {}


def save_machine_tag(tag: Optional[str]) -> Path:
    """Salva ou remove a marca da máquina na configuração local."""
    cfg_path = get_machine_config_path()
    data = load_machine_config()
    if tag is None:
        data.pop("machine", None)
    else:
        data["machine"] = validate_machine_tag(tag)

    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return cfg_path


def resolve_machine_tag(cli_machine: Optional[str]) -> Optional[str]:
    """Resolve a marca da máquina priorizando a flag CLI sobre a config local."""
    if cli_machine is not None:
        if not cli_machine.strip():
            return None
        return validate_machine_tag(cli_machine)

    saved = load_machine_config().get("machine")
    if isinstance(saved, str) and saved.strip():
        try:
            return validate_machine_tag(saved)
        except ValueError as exc:
            print(f"[AVISO] {exc} (ignorando valor salvo).", file=sys.stderr)
    return None


# ---------------------------------------------------------------------------
# Linhagem / linhas do tempo (armazenada no volume VeraCrypt, fora do rclone.conf)
# ---------------------------------------------------------------------------


def get_lineage_path(config_path: Path) -> Path:
    """Retorna o caminho de lineage.json na mesma pasta do rclone.conf."""
    return config_path.parent / LINEAGE_FILENAME


def load_lineage(config_path: Path) -> Optional[Dict[str, Any]]:
    """Carrega a marca de linha do tempo ativa no volume, se existir."""
    lineage_path = get_lineage_path(config_path)
    if not lineage_path.is_file():
        return None
    try:
        data = json.loads(lineage_path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and data.get("origin_id"):
            return data
    except (OSError, json.JSONDecodeError) as exc:
        print(
            f"[AVISO] Não foi possível ler '{lineage_path}': {exc}",
            file=sys.stderr,
        )
    return None


def save_lineage(
    config_path: Path,
    origin_file: str,
    origin_id: str,
    restored_on: Optional[str],
    restored_sha256: str,
    parent_origin_id: Optional[str] = None,
) -> Path:
    """Grava a linhagem ativa no volume VeraCrypt após uma restauração."""
    lineage_path = get_lineage_path(config_path)
    payload: Dict[str, Any] = {
        "origin_file": origin_file,
        "origin_id": origin_id,
        "restored_at": datetime.now().isoformat(timespec="seconds"),
        "restored_on": restored_on,
        "restored_sha256": restored_sha256,
        "parent_origin_id": parent_origin_id,
    }
    lineage_path.parent.mkdir(parents=True, exist_ok=True)
    lineage_path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return lineage_path


def clear_lineage(config_path: Path) -> bool:
    """Remove a marca de linha do tempo ativa (volta para a linha principal)."""
    lineage_path = get_lineage_path(config_path)
    if lineage_path.exists():
        lineage_path.unlink()
        return True
    return False


def parse_backup_filename(filename: str) -> Dict[str, Optional[str]]:
    """Extrai metadados (timestamp, máquina, origem) do nome de um arquivo no histórico."""
    match = BACKUP_NAME_RE.match(filename)
    if not match:
        return {
            "stem": Path(filename).stem,
            "ts": None,
            "machine": None,
            "origin": None,
        }
    return {
        "stem": match.group("stem"),
        "ts": match.group("ts"),
        "machine": match.group("machine"),
        "origin": match.group("origin"),
    }


def extract_origin_id(filename: str) -> str:
    """Extrai um identificador compacto de origem a partir do nome do arquivo restaurado."""
    parsed = parse_backup_filename(filename)
    if parsed["ts"]:
        return parsed["ts"]
    fallback = re.sub(r"[^a-z0-9-]+", "-", Path(filename).stem.lower()).strip("-")
    return (fallback or "restaurado")[:24]


def build_backup_filename(
    db_stem: str,
    timestamp: str,
    machine_tag: Optional[str],
    origin_id: Optional[str],
) -> str:
    """Monta o nome do arquivo versionado no histórico com máquina e origem opcionais."""
    name = f"{db_stem}_{timestamp}"
    if machine_tag:
        name += f"_{machine_tag}"
    if origin_id:
        name += f"__from_{origin_id}"
    return f"{name}.kdbx"


# ---------------------------------------------------------------------------
# Verificação de montagem VeraCrypt / USB / USBGuard (Linux)
# ---------------------------------------------------------------------------


def is_mount_point_active(mount_point: Path) -> bool:
    """Verifica no Linux se o ponto de montagem está efetivamente montado."""
    if not mount_point.is_dir():
        return False

    if os.path.ismount(mount_point):
        return True

    target = str(mount_point.resolve())
    proc_mounts = Path("/proc/mounts")
    if proc_mounts.is_file():
        try:
            with proc_mounts.open("r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    parts = line.split()
                    if len(parts) >= 2 and parts[1] == target:
                        return True
        except OSError:
            pass
    return False


def _is_truthy_rm(value: Any) -> bool:
    """Interpreta o campo 'rm' (removable) do lsblk em diferentes versões do util-linux."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value == 1
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes"}
    return False


def _flatten_lsblk_devices(
    devices: Sequence[Dict[str, Any]],
    parent_tran: str = "",
    parent_rm: bool = False,
) -> List[Dict[str, Any]]:
    """Achata a árvore JSON do lsblk propagando transporte USB e flag removível."""
    flattened: List[Dict[str, Any]] = []
    for dev in devices:
        tran = str(dev.get("tran") or parent_tran or "").lower()
        rm = _is_truthy_rm(dev.get("rm")) or parent_rm
        entry = dict(dev)
        entry["_effective_tran"] = tran
        entry["_effective_rm"] = rm
        flattened.append(entry)

        children = dev.get("children")
        if isinstance(children, list) and children:
            flattened.extend(_flatten_lsblk_devices(children, parent_tran=tran, parent_rm=rm))
    return flattened


def discover_usb_volumes() -> List[Tuple[str, str]]:
    """Detecta dispositivos/partições USB e contêineres VeraCrypt em mídias montadas."""
    candidates: List[Tuple[str, str]] = []
    seen_paths: set[str] = set()

    lsblk_bin = shutil.which("lsblk")
    if not lsblk_bin:
        print(
            "[AVISO] Comando 'lsblk' não encontrado no PATH; "
            "não foi possível listar dispositivos de bloco automaticamente.",
            file=sys.stderr,
        )
        return candidates

    cmd = [
        lsblk_bin,
        "-J",
        "-o",
        "NAME,PATH,SIZE,MODEL,TRAN,RM,TYPE,MOUNTPOINT,LABEL,FSTYPE",
    ]
    try:
        result = subprocess.run(cmd, check=False, text=True, capture_output=True)
    except OSError as exc:
        print(f"[AVISO] Falha ao executar lsblk: {exc}", file=sys.stderr)
        return candidates

    if result.returncode != 0:
        print(f"[AVISO] lsblk retornou erro ({result.returncode}).", file=sys.stderr)
        return candidates

    try:
        payload = json.loads(result.stdout or "{}")
    except json.JSONDecodeError:
        return candidates

    raw_devices = payload.get("blockdevices", [])
    if not isinstance(raw_devices, list):
        return candidates

    all_devices = _flatten_lsblk_devices(raw_devices)
    usb_mountpoints: List[Path] = []

    for dev in all_devices:
        dev_type = str(dev.get("type") or "").lower()
        if dev_type not in {"disk", "part"}:
            continue

        is_usb = dev.get("_effective_tran") == "usb" or bool(dev.get("_effective_rm"))
        if not is_usb:
            continue

        dev_path = str(dev.get("path") or "").strip()
        if not dev_path or dev_path in seen_paths:
            continue

        size = str(dev.get("size") or "?")
        model = str(dev.get("model") or "").strip()
        label = str(dev.get("label") or "").strip()
        fstype = str(dev.get("fstype") or "").strip()
        mountpoint = str(dev.get("mountpoint") or "").strip()

        details = [f"tipo: {dev_type}", f"tam: {size}"]
        if model:
            details.append(f"modelo: {model}")
        if label:
            details.append(f"rótulo: {label}")
        if fstype:
            details.append(f"fs: {fstype}")
        if mountpoint:
            details.append(f"montado em: {mountpoint}")
            usb_mountpoints.append(Path(mountpoint))

        seen_paths.add(dev_path)
        candidates.append((dev_path, f"{dev_path} ({' | '.join(details)})"))

    for mp in usb_mountpoints:
        if not mp.is_dir():
            continue
        try:
            for item in sorted(mp.iterdir()):
                if item.is_file() and item.suffix.lower() in VERACRYPT_CONTAINER_SUFFIXES:
                    item_str = str(item)
                    if item_str not in seen_paths:
                        seen_paths.add(item_str)
                        size_str = format_size(item.stat().st_size)
                        candidates.append(
                            (item_str, f"{item_str} (contêiner VeraCrypt | {size_str})")
                        )
        except OSError:
            continue

    return candidates


def show_usbguard_devices() -> None:
    """Exibe os dispositivos conhecidos/bloqueados pelo usbguard no terminal."""
    usbguard_bin = shutil.which("usbguard")
    if not usbguard_bin:
        print(
            "[AVISO] 'usbguard' não encontrado no PATH. "
            "Verifique se o pendrive está fisicamente conectado ou liberado no sistema.",
            file=sys.stderr,
        )
        return

    print("\n[INFO] Consultando dispositivos no usbguard...")
    try:
        result = subprocess.run(
            [usbguard_bin, "list-devices"],
            check=False,
            text=True,
            capture_output=True,
        )
    except OSError as exc:
        print(f"[AVISO] Falha ao executar usbguard: {exc}", file=sys.stderr)
        return

    if result.returncode == 0:
        output = result.stdout.strip()
        if output:
            print("-" * 78)
            print(output)
            print("-" * 78)
            print(
                "[DICA] Se o pendrive aparecer como 'block', libere-o em outro terminal com:\n"
                "       sudo usbguard allow-device <ID>"
            )
        else:
            print("[INFO] Nenhum dispositivo retornado por 'usbguard list-devices'.")
    else:
        err_msg = result.stderr.strip() or f"código de saída {result.returncode}"
        print(f"[AVISO] Não foi possível listar dispositivos via usbguard: {err_msg}", file=sys.stderr)
        print(
            "[DICA] Execute em outro terminal (com permissão administrativa):\n"
            "       sudo usbguard list-devices\n"
            "       sudo usbguard allow-device <ID>"
        )


def mount_veracrypt_volume(volume_path: str, mount_point: Path) -> bool:
    """Monta interativamente o volume escolhido no mount_point usando veracrypt."""
    veracrypt_bin = shutil.which("veracrypt")
    if not veracrypt_bin:
        print(
            "[ERRO] Executável 'veracrypt' não encontrado no PATH.\n"
            "       Instale o VeraCrypt ou monte o volume manualmente antes de executar o script.",
            file=sys.stderr,
        )
        return False

    print(f"\n[INFO] Iniciando montagem via VeraCrypt: {volume_path} -> {mount_point}")
    print("[INFO] Informe sua senha/PIM/keyfile diretamente no prompt do VeraCrypt.")

    cmd = [veracrypt_bin, "--text", "--mount", volume_path, str(mount_point)]
    try:
        result = subprocess.run(cmd, check=False)
    except OSError as exc:
        print(f"[ERRO] Falha ao executar veracrypt: {exc}", file=sys.stderr)
        return False

    if result.returncode != 0:
        print(
            f"[ERRO] O VeraCrypt encerrou com código {result.returncode}.",
            file=sys.stderr,
        )
        return False

    if not is_mount_point_active(mount_point):
        print(
            f"[ERRO] O VeraCrypt finalizou, mas '{mount_point}' não aparece como montado.",
            file=sys.stderr,
        )
        return False

    print(f"[OK] Volume montado com sucesso em {mount_point}.\n")
    return True


def ensure_veracrypt_mounted_linux(mount_point: Path) -> None:
    """Garante no Linux que o volume VeraCrypt esteja montado antes de prosseguir."""
    if is_mount_point_active(mount_point):
        print(f"[OK] Volume VeraCrypt já montado em {mount_point}.")
        return

    print(f"[AVISO] Nenhum volume VeraCrypt montado em {mount_point}.")

    if not sys.stdin.isatty():
        print(
            "[ERRO] Terminal não interativo: não é possível perguntar qual volume montar.\n"
            f"       Monte o volume em '{mount_point}' antes de executar o script.",
            file=sys.stderr,
        )
        sys.exit(1)

    while True:
        print("[INFO] Verificando dispositivos USB / volumes disponíveis...")
        volumes = discover_usb_volumes()

        if not volumes:
            print(
                "[AVISO] Nenhum pendrive ou dispositivo USB removível foi detectado pelo sistema."
            )
            show_usbguard_devices()
            try:
                answer = input(
                    "\nConecte/libere o pendrive e pressione [Enter] para verificar novamente, "
                    "[M] para informar um caminho manualmente ou [0] para sair: "
                ).strip().lower()
            except EOFError:
                sys.exit(1)

            if answer in {"0", "q", "sair"}:
                print("[INFO] Operação cancelada pelo usuário.")
                sys.exit(1)
            if answer == "m":
                chosen = input("Informe o caminho do dispositivo ou contêiner VeraCrypt: ").strip()
                if chosen and mount_veracrypt_volume(chosen, mount_point):
                    return
            continue

        print("\nVolumes / dispositivos existentes encontrados:")
        for idx, (_, desc) in enumerate(volumes, start=1):
            print(f"  [{idx}] {desc}")
        print("  [M] Informar caminho manualmente (ex.: /dev/sdX1 ou arquivo .hc)")
        print("  [U] Exibir dispositivos no usbguard")
        print("  [R] Recarregar lista de dispositivos")
        print("  [0] Cancelar e sair")

        try:
            choice = input("\nQual volume deseja montar? ").strip().lower()
        except EOFError:
            sys.exit(1)

        if choice in {"0", "q", "sair"}:
            print("[INFO] Operação cancelada pelo usuário.")
            sys.exit(1)
        if choice == "r":
            continue
        if choice == "u":
            show_usbguard_devices()
            continue

        selected_volume: Optional[str] = None
        if choice == "m":
            manual_path = input("Informe o caminho do volume ou contêiner: ").strip()
            if not manual_path:
                print("[AVISO] Caminho vazio; tente novamente.")
                continue
            selected_volume = manual_path
        elif choice.isdigit():
            index = int(choice)
            if 1 <= index <= len(volumes):
                selected_volume = volumes[index - 1][0]
            else:
                print(f"[AVISO] Opção inválida: escolha entre 1 e {len(volumes)}.")
                continue
        else:
            print("[AVISO] Opção inválida; digite o número do volume ou uma das letras listadas.")
            continue

        if selected_volume and mount_veracrypt_volume(selected_volume, mount_point):
            return


# ---------------------------------------------------------------------------
# Checagens pre-flight e operações do rclone
# ---------------------------------------------------------------------------


def check_rclone_available() -> str:
    """Verifica se o executável 'rclone' está disponível no PATH."""
    rclone_path = shutil.which("rclone")
    if not rclone_path:
        print(
            "[ERRO] Executável 'rclone' não encontrado no PATH.\n"
            "       Instale o rclone e certifique-se de que ele esteja acessível no terminal.",
            file=sys.stderr,
        )
        sys.exit(1)
    return rclone_path


def validate_config_file(config_path: Path) -> None:
    """Valida a existência do rclone.conf sem ler ou exibir seu conteúdo."""
    if not config_path.exists():
        print(
            f"[ERRO] Arquivo de configuração do rclone não encontrado: {config_path}\n"
            "       Verifique se o volume VeraCrypt está montado corretamente.",
            file=sys.stderr,
        )
        sys.exit(1)
    if not config_path.is_file():
        print(
            f"[ERRO] O caminho de configuração não é um arquivo regular: {config_path}",
            file=sys.stderr,
        )
        sys.exit(1)


def check_keepass_locks(db_path: Path, force: bool = False) -> None:
    """Verifica se há arquivos de lock/temporários do KeePassXC ativos."""
    lock_candidates = [
        db_path.with_name(f"{db_path.name}.lock"),
        db_path.with_name(f"{db_path.name}.tmp"),
    ]
    found_locks = [p for p in lock_candidates if p.exists()]

    if found_locks:
        lock_names = ", ".join(p.name for p in found_locks)
        print(
            f"[AVISO] Detectado arquivo de lock/temporário do KeePassXC: {lock_names}\n"
            "        O banco pode estar aberto ou sendo salvo neste momento.",
            file=sys.stderr,
        )
        if not force:
            print(
                "[ERRO] Operação abortada por segurança.\n"
                "       Feche o KeePassXC antes de prosseguir ou use '--force' "
                "se tiver certeza de que o arquivo de lock é residual.",
                file=sys.stderr,
            )
            sys.exit(1)
        print("[AVISO] Prosseguindo mesmo com lock presente porque '--force' foi informado.")


def validate_database_file(db_path: Path, force: bool = False) -> None:
    """Executa checagens de segurança (pre-flight) no arquivo do banco KeePassXC."""
    if not db_path.exists():
        print(
            f"[ERRO] Banco de dados não encontrado: {db_path}\n"
            "       Verifique se o volume VeraCrypt está montado corretamente.",
            file=sys.stderr,
        )
        sys.exit(1)

    if not db_path.is_file():
        print(
            f"[ERRO] O caminho do banco não é um arquivo regular: {db_path}",
            file=sys.stderr,
        )
        sys.exit(1)

    suffix = db_path.suffix.lower()
    if suffix in FORBIDDEN_SUFFIXES or suffix != ".kdbx":
        print(
            f"[ERRO] Arquivo recusado por segurança: {db_path.name}\n"
            "       Apenas arquivos '.kdbx' podem ser enviados à nuvem "
            "(keyfiles e configurações nunca são enviados).",
            file=sys.stderr,
        )
        sys.exit(1)

    file_size = db_path.stat().st_size
    if file_size == 0:
        print(
            f"[ERRO] O arquivo do banco está vazio (0 bytes): {db_path}\n"
            "       Backup abortado para evitar sobrescrever a cópia na nuvem.",
            file=sys.stderr,
        )
        sys.exit(1)

    check_keepass_locks(db_path, force=force)


def run_rclone(
    rclone_bin: str,
    args: Sequence[str],
    config_path: Path,
    capture_output: bool = False,
) -> subprocess.CompletedProcess[str]:
    """Executa o rclone com lista de argumentos (sem shell=True) e config explícito."""
    cmd: List[str] = [rclone_bin, *args, "--config", str(config_path)]
    try:
        return subprocess.run(
            cmd,
            check=False,
            text=True,
            capture_output=capture_output,
        )
    except OSError as exc:
        print(f"[ERRO] Falha ao executar o rclone: {exc}", file=sys.stderr)
        sys.exit(1)


def print_context_summary(
    db_path: Path,
    machine_tag: Optional[str],
    lineage: Optional[Dict[str, Any]],
    local_sha256: Optional[str] = None,
) -> None:
    """Imprime um resumo visual claro da máquina, banco local e linha do tempo ativa."""
    print("=" * 78)
    print(f"  Máquina        : {machine_tag or '(não definida — use --set-machine <tag>)'}")
    if lineage and lineage.get("origin_id"):
        origin_id = str(lineage["origin_id"])
        origin_file = str(lineage.get("origin_file") or origin_id)
        restored_at = str(lineage.get("restored_at") or "").replace("T", " ")
        restored_on = lineage.get("restored_on")
        extra = f" em {restored_at}" if restored_at else ""
        if restored_on:
            extra += f" ({restored_on})"
        print(f"  Linha do tempo : ramificada de {origin_id}")
        print(f"  Origem exata   : {origin_file}{extra}")
    else:
        print("  Linha do tempo : principal")

    if db_path.is_file():
        stat = db_path.stat()
        mtime_str = datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M:%S")
        print(f"  Banco local    : {db_path} ({format_size(stat.st_size)} | mod: {mtime_str})")
        if local_sha256:
            print(f"  SHA-256 local  : {local_sha256}")
    else:
        print(f"  Banco local    : {db_path} (não encontrado)")
    print("=" * 78)


def do_status(
    volume_root: Path,
    db_path: Path,
    config_path: Path,
    remote: str,
    machine_tag: Optional[str],
) -> None:
    """Exibe o estado atual da máquina, do volume e da linha do tempo ativa."""
    lineage = load_lineage(config_path)
    local_sha256 = compute_sha256(db_path) if db_path.is_file() else None
    print_context_summary(db_path, machine_tag, lineage, local_sha256=local_sha256)

    origin_id = str(lineage["origin_id"]) if lineage and lineage.get("origin_id") else None
    preview_name = build_backup_filename(
        db_stem=db_path.stem,
        timestamp="YYYY-MM-DD_HHMMSS",
        machine_tag=machine_tag,
        origin_id=origin_id,
    )
    print(f"  Volume         : {volume_root}")
    print(f"  Config máquina : {get_machine_config_path()}")
    print(f"  Linhagem local : {get_lineage_path(config_path)}")
    print(f"  Próximo nome   : {remote}:{HISTORICO_DIR}/{preview_name}")


def do_backup(
    rclone_bin: str,
    db_path: Path,
    config_path: Path,
    remote: str,
    dry_run: bool,
    machine_tag: Optional[str],
) -> str:
    """Executa o envio do banco para 'historico/' e 'latest/' no remote crypt."""
    local_sha256 = compute_sha256(db_path)
    lineage = load_lineage(config_path)
    origin_id = str(lineage["origin_id"]) if lineage and lineage.get("origin_id") else None

    print_context_summary(db_path, machine_tag, lineage, local_sha256=local_sha256)

    timestamp = datetime.now().strftime("%Y-%m-%d_%H%M%S")
    backup_filename = build_backup_filename(
        db_stem=db_path.stem,
        timestamp=timestamp,
        machine_tag=machine_tag,
        origin_id=origin_id,
    )
    historico_dest = f"{remote}:{HISTORICO_DIR}/{backup_filename}"
    latest_dest = f"{remote}:{LATEST_DIR}/{db_path.name}"

    if dry_run:
        print("[INFO] Modo --dry-run ativado: nenhum arquivo será enviado ou alterado.")

    targets = [
        ("histórico versionado", historico_dest),
        ("ponteiro latest", latest_dest),
    ]

    for label, dest in targets:
        print(f"\n[INFO] Enviando para {label}: {dest}")
        args: List[str] = ["copyto", str(db_path), dest, "--progress"]
        if dry_run:
            args.append("--dry-run")

        result = run_rclone(rclone_bin, args, config_path)
        if result.returncode != 0:
            print(
                f"[ERRO] Falha ao enviar para '{dest}' (código de saída do rclone: {result.returncode}).",
                file=sys.stderr,
            )
            sys.exit(1)

    if dry_run:
        print("\n[OK] Simulação (--dry-run) concluída sem erros.")
    else:
        print("\n[OK] Backup concluído com sucesso em 'historico/' e 'latest/'.")

    return local_sha256


def do_verify(
    rclone_bin: str,
    db_path: Path,
    config_path: Path,
    remote: str,
    dry_run: bool,
    local_sha256: Optional[str] = None,
) -> None:
    """Baixa 'latest/<db_name>' para diretório temporário e compara o SHA-256."""
    latest_src = f"{remote}:{LATEST_DIR}/{db_path.name}"
    print(f"\n[INFO] Verificando integridade de {latest_src} contra o banco local...")

    if local_sha256 is None:
        local_sha256 = compute_sha256(db_path)
    print(f"[INFO] SHA-256 local  : {local_sha256}")

    if dry_run:
        print(
            "[INFO] Modo --dry-run ativado: download de verificação ignorado.\n"
            f"       Em execução real, '{latest_src}' seria baixado para um diretório temporário "
            "para comparação de SHA-256."
        )
        return

    with tempfile.TemporaryDirectory(prefix="keepass_verify_") as tmp_dir:
        temp_file = Path(tmp_dir) / db_path.name
        args = ["copyto", latest_src, str(temp_file), "--progress"]
        result = run_rclone(rclone_bin, args, config_path)

        if result.returncode != 0:
            print(
                f"[ERRO] Falha ao baixar '{latest_src}' para verificação "
                f"(código de saída do rclone: {result.returncode}).",
                file=sys.stderr,
            )
            sys.exit(1)

        if not temp_file.is_file():
            print(
                "[ERRO] O arquivo temporário de verificação não foi encontrado após o download.",
                file=sys.stderr,
            )
            sys.exit(1)

        remote_sha256 = compute_sha256(temp_file)
        print(f"[INFO] SHA-256 remoto : {remote_sha256}")

        if not hmac.compare_digest(local_sha256, remote_sha256):
            print(
                "[ERRO] DIVERGÊNCIA DE INTEGRIDADE! O SHA-256 remoto é diferente do banco local.",
                file=sys.stderr,
            )
            sys.exit(1)

    print("[OK] Integridade confirmada: o SHA-256 remoto corresponde exatamente ao banco local.")
    print("[INFO] Arquivo temporário removido automaticamente.")


def do_restore(
    rclone_bin: str,
    db_path: Path,
    config_path: Path,
    remote: str,
    target_filename: str,
    machine_tag: Optional[str],
    dry_run: bool,
    force: bool,
) -> None:
    """Restaura um backup do histórico para o banco local e registra a nova linha do tempo."""
    cleaned_name = target_filename.strip()
    if cleaned_name.startswith(f"{HISTORICO_DIR}/"):
        cleaned_name = cleaned_name[len(HISTORICO_DIR) + 1 :]

    if not cleaned_name or "/" in cleaned_name or "\\" in cleaned_name:
        print(
            f"[ERRO] Nome de arquivo inválido para restauração: '{target_filename}'.\n"
            "       Informe apenas o nome do arquivo listado em '--list' "
            "(ex.: Senhas_2026-12-20_011929_fed.kdbx).",
            file=sys.stderr,
        )
        sys.exit(1)

    if Path(cleaned_name).suffix.lower() != ".kdbx":
        print(
            f"[ERRO] Arquivo recusado: '{cleaned_name}'. Apenas arquivos '.kdbx' podem ser restaurados.",
            file=sys.stderr,
        )
        sys.exit(1)

    check_keepass_locks(db_path, force=force)

    remote_src = f"{remote}:{HISTORICO_DIR}/{cleaned_name}"
    origin_id = extract_origin_id(cleaned_name)
    parsed_target = parse_backup_filename(cleaned_name)
    parent_origin_id = parsed_target["origin"]

    timestamp_now = datetime.now().strftime("%Y-%m-%d_%H%M%S")
    safety_backup = db_path.with_name(f"{db_path.stem}_pre_restore_{timestamp_now}.kdbx")

    print("=" * 78)
    print(f"  Restaurando    : {remote_src}")
    print(f"  Destino local  : {db_path}")
    print(f"  Nova linhagem  : ramificada de {origin_id} (tag nos próximos backups: __from_{origin_id})")
    if db_path.exists():
        print(f"  Cópia de seg.  : {safety_backup}")
    print("=" * 78)

    if dry_run:
        print("[INFO] Modo --dry-run ativado: nenhum arquivo local será alterado.")
        print(f"[OK] Simulação de restauração concluída para '{cleaned_name}'.")
        return

    with tempfile.TemporaryDirectory(prefix="keepass_restore_") as tmp_dir:
        temp_file = Path(tmp_dir) / db_path.name
        print(f"\n[INFO] Baixando '{remote_src}'...")
        result = run_rclone(
            rclone_bin,
            ["copyto", remote_src, str(temp_file), "--progress"],
            config_path,
        )
        if result.returncode != 0:
            print(
                f"[ERRO] Falha ao baixar '{remote_src}' "
                f"(código de saída do rclone: {result.returncode}).",
                file=sys.stderr,
            )
            sys.exit(1)

        if not temp_file.is_file() or temp_file.stat().st_size == 0:
            print(
                "[ERRO] O arquivo baixado está ausente ou vazio (0 bytes). Restauração abortada.",
                file=sys.stderr,
            )
            sys.exit(1)

        restored_sha256 = compute_sha256(temp_file)

        # Cria cópia de segurança do banco atual antes de substituir
        if db_path.exists():
            shutil.copy2(db_path, safety_backup)
            print(f"[INFO] Cópia de segurança salva em: {safety_backup}")

        db_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(temp_file, db_path)

    lineage_file = save_lineage(
        config_path=config_path,
        origin_file=cleaned_name,
        origin_id=origin_id,
        restored_on=machine_tag,
        restored_sha256=restored_sha256,
        parent_origin_id=parent_origin_id,
    )

    print(f"\n[OK] Banco restaurado com sucesso em: {db_path}")
    print(f"[INFO] SHA-256 restaurado : {restored_sha256}")
    print(f"[INFO] Linhagem gravada   : {lineage_file}")
    print(
        f"[INFO] Todos os backups a partir de agora receberão a marca '__from_{origin_id}' "
        "até que você restaure outra versão ou use '--clear-lineage'."
    )


def do_prune(
    rclone_bin: str,
    config_path: Path,
    remote: str,
    db_stem: str,
    prune_days: int,
    dry_run: bool,
) -> None:
    """Remove backups em 'historico/' mais antigos que N dias, sem tocar em 'latest/'."""
    historico_path = f"{remote}:{HISTORICO_DIR}"
    include_pattern = f"{db_stem}_*.kdbx"
    print(
        f"\n[INFO] Removendo backups '{include_pattern}' em '{historico_path}' mais antigos que "
        f"{prune_days} dia(s) (a pasta 'latest/' não será afetada)..."
    )
    if dry_run:
        print("[INFO] Modo --dry-run ativado: nenhum arquivo será apagado.")

    args: List[str] = [
        "delete",
        historico_path,
        "--min-age",
        f"{prune_days}d",
        "--include",
        include_pattern,
        "--verbose",
    ]
    if dry_run:
        args.append("--dry-run")

    result = run_rclone(rclone_bin, args, config_path)
    if result.returncode != 0:
        print(
            f"[ERRO] Falha ao executar limpeza em '{historico_path}' "
            f"(código de saída do rclone: {result.returncode}).",
            file=sys.stderr,
        )
        sys.exit(1)

    if dry_run:
        print("[OK] Simulação de limpeza (--dry-run) concluída.")
    else:
        print("[OK] Limpeza de backups antigos concluída.")


def do_list(
    rclone_bin: str,
    config_path: Path,
    remote: str,
    limit: int = DEFAULT_LIST_LIMIT,
) -> None:
    """Lista os backups em 'historico/' com visualização de máquina e linhas do tempo."""
    historico_path = f"{remote}:{HISTORICO_DIR}"
    print(f"[INFO] Listando backups em '{historico_path}'...")

    args = ["lsjson", historico_path, "--files-only"]
    result = run_rclone(rclone_bin, args, config_path, capture_output=True)

    if result.returncode != 0:
        if result.returncode == 3 or "directory not found" in result.stderr.lower():
            print(f"[INFO] Nenhum backup encontrado: o diretório '{historico_path}' ainda não existe.")
            return
        print(
            f"[ERRO] Falha ao listar '{historico_path}' "
            f"(código de saída do rclone: {result.returncode}).",
            file=sys.stderr,
        )
        if result.stderr.strip():
            print(result.stderr.strip(), file=sys.stderr)
        sys.exit(1)

    try:
        entries: List[Dict[str, Any]] = json.loads(result.stdout or "[]")
    except json.JSONDecodeError as exc:
        print(f"[ERRO] Não foi possível interpretar a resposta do rclone: {exc}", file=sys.stderr)
        sys.exit(1)

    if not entries:
        print(f"[INFO] Nenhum backup encontrado em '{historico_path}'.")
        return

    # Enriquecimento com metadados extraídos do nome do arquivo
    enriched: List[Dict[str, Any]] = []
    timeline_counts: Dict[str, int] = {}
    timeline_machines: Dict[str, set[str]] = {}

    for item in entries:
        name = str(item.get("Name", ""))
        mod_raw = str(item.get("ModTime", ""))
        mod_str = mod_raw[:19].replace("T", " ") if mod_raw else "-"
        size_bytes = int(item.get("Size", 0))
        parsed = parse_backup_filename(name)

        ts_id = parsed["ts"]
        sent_str = format_timestamp_id(ts_id) if ts_id else "-"
        machine = parsed["machine"] or "-"
        origin = parsed["origin"]
        timeline_key = origin if origin else "principal"

        timeline_counts[timeline_key] = timeline_counts.get(timeline_key, 0) + 1
        timeline_machines.setdefault(timeline_key, set())
        if machine != "-":
            timeline_machines[timeline_key].add(machine)

        sort_key = (ts_id or mod_raw, mod_raw, name)
        enriched.append(
            {
                "name": name,
                "sent": sent_str,
                "mod": mod_str,
                "machine": machine,
                "origin": origin,
                "timeline": f"de {origin}" if origin else "principal",
                "size": format_size(size_bytes),
                "sort_key": sort_key,
            }
        )

    # Ordena do envio mais recente para o mais antigo
    enriched.sort(key=lambda row: row["sort_key"], reverse=True)
    total = len(enriched)
    displayed = enriched if limit <= 0 else enriched[:limit]

    lineage = load_lineage(config_path)
    active_timeline = str(lineage["origin_id"]) if lineage and lineage.get("origin_id") else "principal"

    print(f"\nExibindo {len(displayed)} de {total} backup(s) em {historico_path}:")
    header = (
        f"{'ENVIADO EM':<19}  "
        f"{'MODIFICADO EM':<19}  "
        f"{'MAQ':<6}  "
        f"{'LINHA DO TEMPO':<22}  "
        f"{'TAMANHO':>10}  "
        f"ARQUIVO"
    )
    print(header)
    print("-" * max(len(header) + 28, 114))

    for row in displayed:
        print(
            f"{row['sent']:<19}  "
            f"{row['mod']:<19}  "
            f"{row['machine']:<6}  "
            f"{row['timeline']:<22}  "
            f"{row['size']:>10}  "
            f"{row['name']}"
        )

    # Resumo das linhas do tempo
    print("\nResumo das linhas do tempo:")
    ordered_timelines = ["principal"] if "principal" in timeline_counts else []
    ordered_timelines.extend(
        sorted(k for k in timeline_counts.keys() if k != "principal")
    )
    for key in ordered_timelines:
        count = timeline_counts[key]
        machines = sorted(timeline_machines.get(key, set()))
        machines_info = f" | máquinas: {', '.join(machines)}" if machines else ""
        active_badge = "  <-- ATIVA NO PENDRIVE" if key == active_timeline else ""
        prefix = "  * principal" if key == "principal" else f"  +-- ramificada de {key}"
        print(f"{prefix} ({count} backup(s){machines_info}){active_badge}")


def positive_int(value: str) -> int:
    """Validador argparse para inteiros estritamente positivos."""
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Valor inválido '{value}': informe um número inteiro.") from exc
    if parsed < 1:
        raise argparse.ArgumentTypeError("O número de dias deve ser maior ou igual a 1.")
    return parsed


def non_negative_int(value: str) -> int:
    """Validador argparse para inteiros >= 0."""
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Valor inválido '{value}': informe um número inteiro.") from exc
    if parsed < 0:
        raise argparse.ArgumentTypeError("O valor deve ser maior ou igual a 0.")
    return parsed


def build_parser(default_volume_root: Path) -> argparse.ArgumentParser:
    """Constrói o parser de argumentos da linha de comando."""
    default_db = default_volume_root / DEFAULT_DB_FILENAME
    default_config = default_volume_root / "config" / "rclone.conf"

    parser = argparse.ArgumentParser(
        prog="backup.py",
        description=(
            "Backup seguro e versionado do banco KeePassXC para o Google Drive "
            "usando rclone crypt, com suporte a marca de máquina e linhas do tempo."
        ),
        epilog=(
            "Comportamento padrão: sem flags de ação (--list, --verify, --prune-days, "
            "--restore, --status, --set-machine, --clear-machine, --clear-lineage), "
            "executa o backup completo para 'historico/' e 'latest/'. "
            "Use '--backup' junto com outras flags caso queira combiná-las."
        ),
    )

    # Caminhos e remote
    parser.add_argument(
        "--mount-point",
        type=Path,
        default=default_volume_root,
        help=f"Diretório raiz do volume VeraCrypt (padrão: {default_volume_root})",
    )
    parser.add_argument(
        "--db",
        type=Path,
        default=None,
        help=f"Caminho para o arquivo .kdbx local (padrão: {default_db})",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help=f"Caminho para o rclone.conf (padrão: {default_config})",
    )
    parser.add_argument(
        "--remote",
        type=str,
        default=DEFAULT_REMOTE,
        help=f"Nome do remote crypt no rclone.conf (padrão: {DEFAULT_REMOTE})",
    )

    # Identificação da máquina
    parser.add_argument(
        "--machine",
        type=str,
        default=None,
        metavar="TAG",
        help="Sobrescreve a marca da máquina apenas nesta execução (ex.: fed, ccy, win).",
    )
    parser.add_argument(
        "--set-machine",
        type=str,
        default=None,
        metavar="TAG",
        help="Salva permanentemente a marca desta máquina na configuração local (ex.: fed, ccy, win).",
    )
    parser.add_argument(
        "--clear-machine",
        action="store_true",
        help="Remove a marca salva desta máquina na configuração local.",
    )

    # Ações opcionais
    parser.add_argument(
        "--status",
        action="store_true",
        help="Exibe o resumo da máquina, banco local e linha do tempo ativa no pendrive.",
    )
    parser.add_argument(
        "--backup",
        action="store_true",
        help="Força a execução do backup quando combinado com outras flags.",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Baixa 'latest/Senhas.kdbx' para diretório temporário e compara o SHA-256 com o banco local.",
    )
    parser.add_argument(
        "--restore",
        type=str,
        default=None,
        metavar="ARQUIVO",
        help=(
            "Restaura um backup de 'historico/' para o banco local (criando cópia de segurança) "
            "e inicia uma linha do tempo marcada com essa origem."
        ),
    )
    parser.add_argument(
        "--clear-lineage",
        action="store_true",
        help="Limpa a marca de linha do tempo ativa no pendrive (volta para a linha principal).",
    )
    parser.add_argument(
        "--prune-days",
        type=positive_int,
        metavar="N",
        help="Remove backups em 'historico/' mais antigos que N dias (sem afetar 'latest/').",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="Lista os backups em 'historico/' com máquina e resumo das linhas do tempo.",
    )
    parser.add_argument(
        "--limit",
        type=non_negative_int,
        default=DEFAULT_LIST_LIMIT,
        metavar="N",
        help=f"Quantidade de backups exibidos em '--list' (padrão: {DEFAULT_LIST_LIMIT}; 0 = todos).",
    )

    # Modificadores de execução
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Simula as operações sem enviar, apagar ou sobrescrever arquivos.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Ignora o aviso de arquivo de lock (.lock/.tmp) do KeePassXC e prossegue.",
    )
    parser.add_argument(
        "--skip-mount-check",
        action="store_true",
        help="(Linux) Pula a verificação automática de montagem do volume VeraCrypt.",
    )

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Ponto de entrada principal do script."""
    default_volume_root = get_default_volume_root()
    parser = build_parser(default_volume_root)
    args = parser.parse_args(argv)

    # Ações locais da máquina que não dependem do volume VeraCrypt montado
    if args.set_machine is not None:
        try:
            tag = validate_machine_tag(args.set_machine)
        except ValueError as exc:
            print(f"[ERRO] {exc}", file=sys.stderr)
            return 1
        cfg_path = save_machine_tag(tag)
        print(f"[OK] Marca desta máquina definida como '{tag}' em: {cfg_path}")
        if not any(
            [
                args.backup,
                args.verify,
                args.restore,
                args.list,
                args.status,
                args.clear_lineage,
                args.prune_days is not None,
            ]
        ):
            return 0

    if args.clear_machine:
        cfg_path = save_machine_tag(None)
        print(f"[OK] Marca desta máquina removida de: {cfg_path}")
        if not any(
            [
                args.backup,
                args.verify,
                args.restore,
                args.list,
                args.status,
                args.clear_lineage,
                args.prune_days is not None,
            ]
        ):
            return 0

    try:
        remote = normalize_remote(args.remote)
        machine_tag = resolve_machine_tag(args.machine)
    except ValueError as exc:
        print(f"[ERRO] {exc}", file=sys.stderr)
        return 1

    volume_root: Path = args.mount_point

    # No Linux, verifica antes de tudo se o volume VeraCrypt está montado
    if is_linux() and not args.skip_mount_check:
        ensure_veracrypt_mounted_linux(volume_root)

    db_path = (args.db if args.db is not None else volume_root / DEFAULT_DB_FILENAME).resolve()
    config_path = (
        args.config if args.config is not None else volume_root / "config" / "rclone.conf"
    ).resolve()

    if args.clear_lineage:
        if clear_lineage(config_path):
            print("[OK] Marca de linha do tempo removida: próximos backups voltarão à linha 'principal'.")
        else:
            print("[INFO] Nenhuma marca de linha do tempo ativa encontrada (já está na linha 'principal').")
        if not any(
            [
                args.backup,
                args.verify,
                args.restore,
                args.list,
                args.status,
                args.prune_days is not None,
            ]
        ):
            return 0

    if args.status:
        do_status(
            volume_root=volume_root,
            db_path=db_path,
            config_path=config_path,
            remote=remote,
            machine_tag=machine_tag,
        )
        if not any(
            [
                args.backup,
                args.verify,
                args.restore,
                args.list,
                args.prune_days is not None,
            ]
        ):
            return 0

    # Determina quais ações de rclone executar
    has_explicit_action = bool(
        args.verify
        or args.prune_days is not None
        or args.list
        or args.restore is not None
        or args.status
        or args.clear_lineage
    )
    run_backup = args.backup or not has_explicit_action

    # Pre-flight comum: rclone no PATH e existência do rclone.conf
    rclone_bin = check_rclone_available()
    validate_config_file(config_path)

    # Restauração (se solicitada, ocorre antes de backup/verify)
    if args.restore is not None:
        do_restore(
            rclone_bin=rclone_bin,
            db_path=db_path,
            config_path=config_path,
            remote=remote,
            target_filename=args.restore,
            machine_tag=machine_tag,
            dry_run=args.dry_run,
            force=args.force,
        )

    # Validação do banco local (necessária para backup e verify)
    if run_backup or args.verify:
        validate_database_file(db_path, force=args.force)

    local_sha256: Optional[str] = None

    if run_backup:
        local_sha256 = do_backup(
            rclone_bin=rclone_bin,
            db_path=db_path,
            config_path=config_path,
            remote=remote,
            dry_run=args.dry_run,
            machine_tag=machine_tag,
        )

    if args.verify:
        do_verify(
            rclone_bin=rclone_bin,
            db_path=db_path,
            config_path=config_path,
            remote=remote,
            dry_run=args.dry_run,
            local_sha256=local_sha256,
        )

    if args.prune_days is not None:
        do_prune(
            rclone_bin=rclone_bin,
            config_path=config_path,
            remote=remote,
            db_stem=db_path.stem,
            prune_days=args.prune_days,
            dry_run=args.dry_run,
        )

    if args.list:
        do_list(
            rclone_bin=rclone_bin,
            config_path=config_path,
            remote=remote,
            limit=args.limit,
        )

    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n[AVISO] Operação interrompida pelo usuário.", file=sys.stderr)
        sys.exit(130)
