#!/usr/bin/env python3
"""Backup seguro e versionado do banco KeePassXC via rclone crypt.

Este script utiliza apenas a biblioteca padrão do Python 3 e funciona de forma
cross-platform (Windows 11, CachyOS Linux, Fedora Workstation) a partir de um
volume VeraCrypt montado.

Estrutura esperada dentro do volume VeraCrypt:
    <RAIZ_DO_VOLUME>/Senhas.kdbx
    <RAIZ_DO_VOLUME>/config/rclone.conf

No Linux, o diretório padrão do volume é '/media/veracrypt1'. Caso ainda não
esteja montado, o script verifica se há pendrive/dispositivo USB conectado,
exibe os dispositivos do usbguard se necessário e pergunta qual volume montar
via VeraCrypt.

Destinos no remote criptografado (padrão: gdrive_crypt:):
    gdrive_crypt:historico/Senhas_YYYY-MM-DD_HHMMSS.kdbx
    gdrive_crypt:latest/Senhas.kdbx
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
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

# Extensões proibidas por segurança (nunca enviar keyfiles ou configs à nuvem)
FORBIDDEN_SUFFIXES = {".keyx", ".key", ".conf", ".cfg", ".ini", ".pem", ".lock"}
VERACRYPT_CONTAINER_SUFFIXES = {".hc", ".tc", ".vc"}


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
# Verificação de montagem VeraCrypt / USB / USBGuard (Linux)
# ---------------------------------------------------------------------------


def is_mount_point_active(mount_point: Path) -> bool:
    """Verifica no Linux se o ponto de montagem está efetivamente montado."""
    if not mount_point.is_dir():
        return False

    if os.path.ismount(mount_point):
        return True

    # Verificação complementar em /proc/mounts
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
    """Detecta dispositivos/partições USB e contêineres VeraCrypt em mídias montadas.

    Retorna uma lista de tuplas (caminho_do_volume, descricao_amigavel).
    """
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

    # Procura arquivos de contêiner VeraCrypt na raiz das mídias USB já montadas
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

    # Checagem de arquivos de lock / escrita temporária do KeePassXC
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
                "[ERRO] Backup abortado por segurança.\n"
                "       Feche o KeePassXC antes de executar o backup ou use '--force' "
                "se tiver certeza de que o arquivo de lock é residual.",
                file=sys.stderr,
            )
            sys.exit(1)
        print("[AVISO] Prosseguindo mesmo com lock presente porque '--force' foi informado.")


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


def do_backup(
    rclone_bin: str,
    db_path: Path,
    config_path: Path,
    remote: str,
    dry_run: bool,
) -> str:
    """Executa o envio do banco para 'historico/' e 'latest/' no remote crypt.

    Retorna o SHA-256 local calculado antes do envio.
    """
    db_size = db_path.stat().st_size
    print(f"[INFO] Banco local : {db_path} ({format_size(db_size)})")
    local_sha256 = compute_sha256(db_path)
    print(f"[INFO] SHA-256     : {local_sha256}")

    timestamp = datetime.now().strftime("%Y-%m-%d_%H%M%S")
    historico_dest = f"{remote}:{HISTORICO_DIR}/{db_path.stem}_{timestamp}.kdbx"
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
    """Lista os últimos backups disponíveis em 'historico/'."""
    historico_path = f"{remote}:{HISTORICO_DIR}"
    print(f"[INFO] Listando backups em '{historico_path}'...")

    args = ["lsjson", historico_path, "--files-only"]
    result = run_rclone(rclone_bin, args, config_path, capture_output=True)

    if result.returncode != 0:
        # Código 3 no rclone indica diretório não encontrado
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

    # Ordena do mais recente para o mais antigo por ModTime (ISO-8601)
    entries.sort(key=lambda item: str(item.get("ModTime", "")), reverse=True)
    total = len(entries)
    displayed = entries[:limit]

    print(f"\nÚltimos {len(displayed)} de {total} backup(s) em {historico_path}:")
    print(f"{'MODIFICADO EM':<26}  {'TAMANHO':>10}  ARQUIVO")
    print("-" * 74)
    for item in displayed:
        mod_time = str(item.get("ModTime", ""))[:19].replace("T", " ")
        size_str = format_size(int(item.get("Size", 0)))
        name = str(item.get("Name", ""))
        print(f"{mod_time:<26}  {size_str:>10}  {name}")


def positive_int(value: str) -> int:
    """Validador argparse para inteiros estritamente positivos."""
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Valor inválido '{value}': informe um número inteiro.") from exc
    if parsed < 1:
        raise argparse.ArgumentTypeError("O número de dias deve ser maior ou igual a 1.")
    return parsed


def build_parser(default_volume_root: Path) -> argparse.ArgumentParser:
    """Constrói o parser de argumentos da linha de comando."""
    default_db = default_volume_root / DEFAULT_DB_FILENAME
    default_config = default_volume_root / "config" / "rclone.conf"

    parser = argparse.ArgumentParser(
        prog="backup.py",
        description=(
            "Backup seguro e versionado do banco KeePassXC para o Google Drive "
            "usando rclone crypt."
        ),
        epilog=(
            "Comportamento padrão: sem flags de ação (--list, --verify, --prune-days), "
            "executa o backup completo para 'historico/' e 'latest/'. "
            "Use '--backup' junto com outras flags caso queira combiná-las em uma única execução."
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

    # Ações opcionais
    parser.add_argument(
        "--backup",
        action="store_true",
        help="Força a execução do backup quando combinado com --verify, --prune-days ou --list.",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Baixa 'latest/Senhas.kdbx' para diretório temporário e compara o SHA-256 com o banco local.",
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
        help="Lista os últimos backups disponíveis em 'historico/'.",
    )

    # Modificadores de execução
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Simula as operações do rclone sem enviar nem apagar nenhum arquivo.",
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

    try:
        remote = normalize_remote(args.remote)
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

    # Determina quais ações executar
    has_explicit_action = bool(args.verify or args.prune_days is not None or args.list)
    run_backup = args.backup or not has_explicit_action

    # Pre-flight comum: rclone no PATH e existência do rclone.conf
    rclone_bin = check_rclone_available()
    validate_config_file(config_path)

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
        )

    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n[AVISO] Operação interrompida pelo usuário.", file=sys.stderr)
        sys.exit(130)
