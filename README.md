# rclone Personal Backup (KeePassXC + VeraCrypt + rclone crypt)

Repositório pessoal com:
- **Página OAuth estática** ([index.html](index.html) e [privacy.html](privacy.html)) utilizada na autenticação pessoal do `rclone` com o Google Drive.
- **Script de backup cross-platform** ([scripts/backup.py](scripts/backup.py)) em Python 3 (apenas biblioteca padrão, sem dependências externas) para backup seguro e versionado do banco KeePassXC (`Senhas.kdbx`) usando `rclone crypt`.

---

## Estrutura do Repositório

```text
.
├── index.html                  # Página inicial (OAuth Google / GitHub Pages)
├── privacy.html                # Política de privacidade (OAuth Google)
├── .gitignore                  # Bloqueia .kdbx, .keyx, rclone.conf, .hc, etc.
├── config/
│   └── rclone.conf.example     # Modelo sanitizado do rclone.conf (sem credenciais)
└── scripts/
    └── backup.py               # Script principal de backup (Python 3 stdlib)
```

## Estrutura Esperada no Volume VeraCrypt

```text
<RAIZ_DO_VOLUME>/
├── Senhas.kdbx                 # Banco soberano do KeePassXC
└── config/
    └── rclone.conf             # Configuração autenticada do rclone (NUNCA versionar)
```

- **Linux (CachyOS / Fedora):** o ponto de montagem padrão é `/media/veracrypt1`.
- **Windows 11:** detecta automaticamente a raiz do volume a partir da localização do script (`Path(__file__).resolve().parent.parent`), ou pode ser informado via `--mount-point`.

### Destinos no Google Drive (`gdrive_crypt:`)
- Histórico versionado: `gdrive_crypt:historico/Senhas_YYYY-MM-DD_HHMMSS[_<maquina>][__from_<origem>].kdbx`
  - Sem máquina / linha principal: `Senhas_2026-12-20_012205.kdbx`
  - Com marca de máquina (`fed`): `Senhas_2026-12-20_012205_fed.kdbx`
  - Após restaurar uma versão anterior (nova linha do tempo): `Senhas_2026-12-20_020510_ccy__from_2026-12-20_011929.kdbx`
- Ponteiro mais recente: `gdrive_crypt:latest/Senhas.kdbx`

---

## Pré-requisitos

- **Python 3.8+** (apenas biblioteca padrão)
- **rclone** disponível no `PATH`
- **VeraCrypt** (no Linux, o script pode acionar a montagem interativa automaticamente)
- **usbguard** *(opcional, Linux)*: consultado automaticamente caso nenhum pendrive seja detectado pelo sistema

---

## Como Usar

### Linux (CachyOS / Fedora — `bash` e `fish`)

No Linux, o script verifica primeiro se `/media/veracrypt1` já está montado. Caso não esteja:
1. Procura dispositivos USB removíveis (`lsblk`) e contêineres VeraCrypt (`.hc`, `.tc`, `.vc`).
2. Se nenhum pendrive for encontrado, exibe a saída do `usbguard list-devices` para facilitar a liberação do dispositivo.
3. Lista os volumes disponíveis e pergunta qual montar interativamente via `veracrypt` (sem o script ler sua senha).

```bash
# Configurar marca opcional desta máquina (ex.: fed, ccy, win)
python3 scripts/backup.py --set-machine fed

# Ver status da máquina, banco local e linha do tempo ativa
python3 scripts/backup.py --status

# Simulação segura (não envia nem apaga nada)
python3 scripts/backup.py --dry-run

# Backup padrão (envia para historico/ e latest/)
python3 scripts/backup.py

# Backup + verificação de integridade SHA-256
python3 scripts/backup.py --backup --verify

# Apenas verificar se latest/Senhas.kdbx na nuvem bate com o local
python3 scripts/backup.py --verify

# Listar os backups com colunas de máquina e linhas do tempo
python3 scripts/backup.py --list

# Restaurar uma versão anterior (cria cópia de segurança e inicia nova linha do tempo)
python3 scripts/backup.py --restore Senhas_2026-12-20_011929_fed.kdbx
```

### Windows 11 (PowerShell)

Com o volume VeraCrypt montado (ex.: `V:\`):

```powershell
# Simulação segura
py V:\scripts\backup.py --dry-run

# Backup padrão
py V:\scripts\backup.py

# Backup + verificação de integridade SHA-256
py V:\scripts\backup.py --backup --verify

# Listar os últimos backups disponíveis
py V:\scripts\backup.py --list
```

---

## Limpeza de Backups Antigos (`--prune-days`)

Sempre simule antes com `--dry-run` para conferir quais arquivos seriam removidos:

```bash
# 1. Simular remoção de backups com mais de 90 dias
python3 scripts/backup.py --prune-days 90 --dry-run

# 2. Executar remoção real (afeta apenas historico/Senhas_*.kdbx; nunca toca em latest/)
python3 scripts/backup.py --prune-days 90
```

---

## Opções Disponíveis

| Flag | Descrição |
| --- | --- |
| `--mount-point PATH` | Raiz do volume VeraCrypt (padrão: `/media/veracrypt1` no Linux) |
| `--db PATH` | Caminho do arquivo `.kdbx` local |
| `--config PATH` | Caminho do `rclone.conf` |
| `--remote NOME` | Nome do remote crypt (padrão: `gdrive_crypt`) |
| `--set-machine TAG` | Salva a marca desta máquina na config local (ex.: `fed`, `ccy`, `win`) |
| `--machine TAG` | Sobrescreve a marca da máquina apenas nesta execução |
| `--clear-machine` | Remove a marca salva desta máquina |
| `--status` | Mostra máquina configurada, banco local, linha do tempo ativa e prévia do próximo nome |
| `--backup` | Combina execução do backup com `--verify`, `--prune-days`, `--restore` ou `--list` |
| `--verify` | Baixa `latest/Senhas.kdbx` em diretório temporário, compara SHA-256 e remove o temporário |
| `--restore ARQUIVO` | Restaura um backup de `historico/` (salvando cópia de segurança) e marca a nova linha do tempo |
| `--clear-lineage` | Limpa a marca de linha do tempo no pendrive (volta para a linha `principal`) |
| `--prune-days N` | Remove backups em `historico/` mais antigos que `N` dias (não toca em `latest/`) |
| `--list` | Lista os backups em `historico/` com máquina, datas e resumo das linhas do tempo |
| `--limit N` | Limite de backups exibidos no `--list` (padrão: `20`; `0` = todos) |
| `--dry-run` | Simula operações do `rclone` sem enviar nem apagar arquivos |
| `--force` | Prossegue mesmo se houver arquivo de lock (`.lock` / `.tmp`) do KeePassXC |
| `--skip-mount-check` | *(Linux)* Pula a verificação automática de montagem do VeraCrypt |

---

## Segurança

- **Nunca versione** `Senhas.kdbx`, arquivos `.keyx`/`.key`, contêineres `.hc` ou o `rclone.conf` real. O [.gitignore](.gitignore) já bloqueia esses padrões por segurança.
- O script envia exclusivamente arquivos `.kdbx` via `rclone copyto` (nunca diretórios inteiros, keyfiles ou `rclone.conf`).
- Nenhuma senha, token OAuth ou conteúdo do `rclone.conf` é impresso no terminal ou gravado em disco.
