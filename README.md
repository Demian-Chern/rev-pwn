# ctfkit

[![CI](https://github.com/Demian-Chern/rev-pwn/actions/workflows/ci.yml/badge.svg)](https://github.com/Demian-Chern/rev-pwn/actions/workflows/ci.yml)

Утилита-помощник для CTF под **Linux ELF x86-64** (rev + pwn): быстрый триаж
бинаря, генерация скелета эксплойта на pwntools, ROP/GOT-хелперы. Чистый пакет
без внешних зависимостей для базового режима + сборка в один портируемый
`ctfkit.pyz`, который можно `scp`-ом кинуть на любую тачку с Python 3.

```
   __  ____ _____ _    _ _
  / _||  _ \_   _| |/ /(_) |_
 | |  | | | || | | ' / | | __|   rev + pwn, Linux ELF x86-64
 | |_ | |_| || | | . \ | | |_
  \__||____/ |_| |_|\_\|_|\__|
```

## Интерфейс

Кроме CLI и TUI есть веб-панель (`ctfkit web`) — все команды в браузере с цветным
выводом, на одном stdlib, без зависимостей:

![ctfkit web UI](docs/ctfkit-web.svg)

## Команды

| Команда | Что делает |
|---|---|
| `auto <bin>` | **автопвн в один вызов**: сам выбирает ret2win/system/rop, находит оффсет, запускает (локально/`--remote`), забирает флаг |
| `autorev <bin>` | **rev-recon в один вызов**: triage → funcs → decompile --auto → xref |
| `fmt <bin>` | format-string autopwn: авто-оффсет + `--write ADDR=VALUE` (GOT-overwrite) |
| `report <bin>` | черновик `writeup.md` по найденному (инфа, митигации, стратегия) |
| `flag <file>` | выдрать `flag{...}` из любого файла (strings + формат), file-type по magic |
| `decompile <bin>` | псевдо-C функции (radare2/objdump); `--auto` сам находит ключевую функцию |
| `funcs <bin>` | список функций с пометкой интересных (check/win/flag/...) |
| `xref <bin> [str]` | какая функция ссылается на строку — вытаскивает константы-пароли |
| `triage <bin>` | полный разбор ELF + вектор атаки; **понимает и Windows PE (.exe)** |
| `pwn <bin>` | скелет эксплойта (BOF / ret2win / ret2libc / fmtstr); `--auto-offset`, `--libc`, `--libc-leak` |
| `offset <bin>` | авто-поиск оффсета переполнения (свой cyclic + gdb) |
| `onegadget <libc>` | магические `execve("/bin/sh")` гаджеты + их constraints |
| `libcid --leak sym=addr` | опознание libc по утечке (libc.rip / офлайн), `--download` |
| `heap <bin>` | скелет под heap-челлендж: парсит меню, даёт обёртки + шпаргалку |
| `solve <bin> --find TEXT` | символьно решает crackme через angr (находит вход/флаг) |
| `patchelf <bin> --libc <libc>` | патчит копию бинаря под нужную libc (ld + replace-needed) |
| `seccomp <bin>` | дамп seccomp-фильтра (seccomp-tools) или статическая эвристика |
| `shellcode <kind>` | генерит shellcode (sh / orw / exec / srop) через pwntools |
| `rop <bin>` | ROP-гаджеты и `/bin/sh` |
| `libc <bin> <libc>` | GOT/PLT, оффсеты, one_gadget'ы |
| `web` | локальный веб-интерфейс в браузере |
| *(без аргументов)* | интерактивное меню (TUI) |

## Что делает

- **auto** — автопвн «изи» тасков в один вызов: триажит бинарь, выбирает стратегию
  (`ret2win` / `ret2system` / авто-ROP `execve`), сам находит оффсет (cyclic+gdb),
  строит пейлоад и запускает локально или по `--remote host:port`, затем ищет флаг
  в выводе. Если выбранная стратегия не дала флаг — **сам перебирает остальные**
  (ret2win → ret2system → rop-execve). Для тасков с меню/баннером — `--after
  "Name: "`. `ret2libc` (нужен leak+libc) не стреляет вслепую, а генерит скелет.
  Без pwntools — тоже отдаёт скелет.
- **flag** — вытащить `flag{...}` (или `--format picoCTF`) из любого файла: strings
  + регэкс + определение типа по magic-байтам. Работает на ELF, PE, образах, дампах.
- **decompile / funcs** — псевдо-C функции для средних rev-тасков: лучший доступный
  бэкенд (radare2 `pdg`/`pdc`, иначе objdump), детект упаковщика. `funcs` выводит
  список функций и помечает интересные (check/win/flag/decrypt/…), а
  `decompile --auto` сам выбирает ключевую функцию и декомпилит её.
- **xref** — находит, какая функция ссылается на строку (radare2 `izzj`+`axtj`),
  и подсвечивает строки, которые дёргает проверочная функция или которые похожи
  на флаг — часто это и есть пароль из `strcmp(input, "...")`. Без radare2 —
  фоллбэк на флаг-строки.
- **autorev** — весь rev-recon одной командой: `triage → funcs → decompile --auto
  → xref` со сводкой, как `auto` для pwn.
- **fmt** — format-string autopwn: сам пробит оффсет формата (`%p`-проба) и строит
  `fmtstr_payload` для записи по адресу (`--write 0x<got>=0x<target>`).
- **report** — черновик `writeup.md` под портфолио: инфа о бинаре, митигации,
  опасные импорты, win-функции, выбранная стратегия. Остаётся дописать анализ.

- **triage** — за один запуск: тип файла, `checksec` (RELRO/Canary/NX/PIE),
  опасные импорты (`gets`, `system`, `printf`, `malloc`/`free`…), поиск
  win/backdoor-функций по именам, интересные строки (`/bin/sh`, `flag`, `%n`…),
  GOT/PLT, превью дизассемблера `main`/`vuln`, и **эвристическая подсказка**
  вектора атаки (BOF / format string / heap / ret2libc / ret2win).
  Распознаёт и **Windows PE (.exe/.dll)**: Windows-checksec (ASLR / DEP / CFG /
  High-Entropy из DllCharacteristics), арку, subsystem, подозрительные WinAPI.
- **pwn** — генерит готовый скелет эксплойта под конкретный бинарь: уже
  проставлены митигации, найденные символы, `pop rdi`/`ret`, `system@plt`,
  win-функции, и выбрана подходящая заготовка тела. Переключатель local/GDB/REMOTE.
  С флагом `--auto-offset` сразу прогоняет бинарь и подставляет найденный `OFFSET`.
- **offset** — авто-поиск оффсета переполнения: кидает в бинарь циклический
  паттерн (De Bruijn), ловит креш под `gdb` и по `$pc` считает расстояние до
  сохранённого RIP. Не зависит от ASLR/PIE, работает без pwntools. **Запускает
  бинарь локально** — только для своих/CTF-челленджей.
- **rop** — полезные гаджеты (`pop rdi; ret`, `leave; ret`, `syscall`…) и `/bin/sh`.
- **onegadget** — магические адреса `execve("/bin/sh")` из libc через `one_gadget`,
  с их constraints. Встроено и в `libc`, и в `pwn --libc` (впишет в скелет).
- **heap** — скелет под heap-челлендж: парсит меню (alloc/free/edit/show + номера
  и промпты), генерит обёртки `alloc/free/edit/show` и шпаргалку по
  tcache/UAF/double-free.
- **solve** — символьное решение crackme через **angr**: ищет вход (stdin или
  `--arg`), приводящий к успеху (`--find "Correct"` или `--find-addr`), избегая
  `--avoid`. angr — опциональная тяжёлая зависимость (`pip install ctfkit[solve]`).
- **patchelf** — чтобы чужой челлендж запускался под нужной libc: находит loader
  (`ld-*.so`) рядом с libc, печатает `patchelf --set-interpreter` / `--replace-needed`,
  а с `--apply` патчит **копию** бинаря (оригинал не трогает).
- **seccomp** — дамп seccomp-фильтра через `seccomp-tools dump`; без тулзы — статическая
  эвристика (ссылки на prctl/seccomp) и подсказка, как поставить.
- **shellcode** — генератор через pwntools shellcraft: `sh`, `orw`/`cat <file>` (читать
  флаг), `exec`, плюс печатный шаблон SROP. Выдаёт байты (hex/escaped) и сниппет.
- **web** — локальный веб-интерфейс в браузере (на stdlib, без зависимостей):
  панель с кнопками на все команды и цветным выводом. Слушает только `127.0.0.1`,
  API защищён токеном.
- **libcid** — определение libc по утечке: `--leak puts=0x..340` → подбирает
  версию libc (онлайн через libc.rip или офлайн по папке `--libs`), считает базу
  из лика и резолвит `system`/`str_bin_sh`/прочее. С `--download` качает опознанную
  libc (только с libc.rip, с проверкой ELF). А `pwn --libc-leak ...` делает всё
  сразу: опознаёт → скачивает → вписывает libc и one_gadget'ы в скелет.
- **libc** — GOT/PLT + заметки по ret2libc; с переданным `libc.so.6` вытащит
  оффсеты `system`/`puts`/`/bin/sh` и one_gadget'ы.
- **без аргументов** — интерактивное меню (TUI).

## Структура проекта

```
ctfkit/
  __init__.py     версия
  __main__.py     python -m ctfkit
  ui.py           цвета, вывод, баннер
  shell.py        обёртки над readelf/objdump/nm
  elf.py          загрузка ELF, символы, таблицы эвристик, pwntools-детект
  checksec.py     митигации (+ тихий вариант для кодогенерации)
  autopwn.py      автопвн-оркестратор (ret2win/system/rop) + команда auto
  autorev.py      rev-recon в один вызов (autorev)
  fmtstr.py       format-string autopwn (команда fmt)
  report.py       черновик writeup.md (команда report)
  decompile.py    псевдо-C (radare2/objdump) + функции + детект упаковщика
  xref.py         xref к строкам (radare2) + извлечение констант
  misc.py         flag-экстрактор + определение типа файла
  triage.py       анализ ELF + команда triage (детект формата)
  pe.py           разбор Windows PE (.exe) + PE-checksec
  rop.py          ROP-гаджеты, GOT/PLT + команда rop
  pwngen.py       шаблон и генератор эксплойта + команда pwn
  offset.py       авто-поиск BOF-оффсета (свой cyclic + gdb)
  onegadget.py    обёртка над one_gadget + парсер constraints
  libcid.py       определение libc по leak (libc.rip + офлайн)
  heap.py         парсер меню + генератор heap-скелета
  web.py          локальный веб-интерфейс (stdlib http.server)
  libc.py         ret2libc-хелпер + команда libc
  tui.py          интерактивное меню
  cli.py          argparse + диспетчер
pyproject.toml    установка, точка входа `ctfkit`
make_pyz.py       сборка одного файла ctfkit.pyz (zipapp)
```

## Установка / запуск

Несколько способов — выбирай под ситуацию.

**0. С PyPI (после релиза, см. [RELEASING.md](RELEASING.md)):**
```bash
pip install ctfkit
ctfkit triage ./chall
```

**1. Поставить как пакет (локальная разработка):**
```bash
pip install -e ".[full]"     # [full] = тянет pwntools
ctfkit triage ./chall
```
После `pip install` команда **`ctfkit` доступна из любой папки** (ставится лаунчер
в `Scripts/` у Python). Если шелл её не находит — каталог `Scripts` (Windows) или
`~/.local/bin` (Linux) не на `PATH`; добавь его, либо поставь изолированно через
[pipx](https://pipx.pypa.io): `pipx install .` сам пропишет команду в `PATH`.

**2. Без установки, прямо из папки:**
```bash
python3 -m ctfkit triage ./chall
```

**3. Один файл на удалённую тачку (главная фишка):**
```bash
python3 make_pyz.py              # собирает ctfkit.pyz
scp ctfkit.pyz user@box:~/
python3 ctfkit.pyz triage ./chall
```
`ctfkit.pyz` уже лежит в репо собранным — можно сразу копировать. После правок
кода пересобери через `python3 make_pyz.py`.

### Зависимости

Базовый режим работает **без зависимостей** (fallback на `readelf`/`objdump`/`nm`).
Для полной точности:
```bash
pip install pwntools          # точный checksec, символы, ROP
sudo apt install binutils     # readelf/objdump/nm для fallback
sudo apt install gdb patchelf # gdb для `offset`, patchelf для `patchelf --apply`
gem install one_gadget        # нужен для `onegadget` / `pwn --libc`
gem install seccomp-tools     # нужен для `seccomp` (иначе статическая эвристика)
sudo apt install radare2      # лучший бэкенд для `decompile` (pdg/pdc)
pip install ROPgadget ropper  # опционально, rop без pwntools
```

## Примеры

```bash
ctfkit auto ./chall             # автопвн в один вызов (ret2win/system/rop)
```
```bash
ctfkit auto ./chall --remote ctf.io:1337   # автопвн удалённого сервиса
```
```bash
ctfkit auto ./chall --after "Name: "        # дождаться промпта, потом слать
```
```bash
ctfkit flag ./dump.bin          # выдрать flag{...} из любого файла
```
```bash
ctfkit triage ./chall           # ELF — после pip install работает из любой папки
```
```bash
ctfkit triage ./chall.exe       # Windows PE: checksec + WinAPI + строки
```
```bash
python3 -m ctfkit pwn ./chall -o exploit.py --host ctf.example.com --port 1337
```
```bash
python3 -m ctfkit pwn ./chall --auto-offset        # прогнать и вписать OFFSET
```
```bash
python3 -m ctfkit offset ./chall                   # только найти оффсет
```
```bash
python3 -m ctfkit offset ./chall --update exploit.py   # и вписать его в скелет
```
```bash
python3 -m ctfkit onegadget ./libc.so.6                # магические execve-гаджеты
```
```bash
python3 -m ctfkit libcid --leak puts=0x7f3b2c0a4340    # опознать libc по утечке
```
```bash
python3 -m ctfkit libcid --leak puts=0x..340 --libs ./libs   # офлайн, по своей папке
```
```bash
python3 -m ctfkit libcid --leak puts=0x..340 --download      # скачать опознанную libc
```
```bash
python3 -m ctfkit pwn ./chall --libc-leak puts=0x..340       # опознать+скачать+вписать
```
```bash
python3 -m ctfkit pwn ./chall --libc ./libc.so.6       # вписать libc + one_gadget'ы
```
```bash
python3 -m ctfkit heap ./chall -o heap.py              # скелет под heap-челлендж
```
```bash
python3 -m ctfkit solve ./crackme --find "Correct!"    # символьно найти флаг (angr)
```
```bash
python3 -m ctfkit patchelf ./chall --libc ./libc.so.6 --apply   # запуск под этой libc
```
```bash
python3 -m ctfkit seccomp ./chall                      # дамп seccomp-фильтра
```
```bash
python3 -m ctfkit shellcode orw --arg flag.txt -o sc.bin   # shellcode «прочитать флаг»
```
```bash
python3 -m ctfkit web                                   # веб-интерфейс в браузере
```
```bash
python3 -m ctfkit rop ./chall
```
```bash
python3 -m ctfkit libc ./chall ./libc.so.6
```

### Запуск сгенерированного эксплойта

```bash
python3 exploit.py           # локальный процесс
python3 exploit.py GDB       # локально под gdb (нужен tmux)
python3 exploit.py REMOTE    # коннект к HOST:PORT
```

Дальше: находишь `OFFSET` через `cyclic`, доводишь выбранную заготовку — и го.

## Тесты

Юнит-тесты чистой логики (cyclic, парсер one_gadget, все ветки генератора,
MiniELF, CLI) не требуют pwntools/gdb/one_gadget — только `pytest`:

```bash
pip install -e ".[dev]"
python -m pytest
```

На каждый push GitHub Actions гоняет их на Python 3.8–3.13 и собирает `ctfkit.pyz`
(см. бейдж вверху и `.github/workflows/ci.yml`).

## Заметки

- Цвет отключается через `NO_COLOR=1` или при выводе не в терминал.
- Эвристики — подсказки, а не истина: сложные челленджи всё равно открывай в
  Ghidra/IDA. ctfkit экономит первые 10 минут рутины.
- Только для бинарей, которые тебе разрешено анализировать (CTF / свои).

## Хотелки на будущее

- доставка паттерна через `recvuntil`-промпт и сокет (для авто-оффсета по сети)
- готовые заготовки эксплойтов под конкретные техники (house-of-*, FSOP)
- авто-скачивание `ld` с libc.rip, чтобы `patchelf` работал без локального loader'а
- готовые заготовки эксплойтов под техники (house-of-*, FSOP)
- публикация на PyPI (`pip install ctfkit`)
