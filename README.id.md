# mcpproof (Bahasa Indonesia)

**Scanner keamanan MCP yang hanya melaporkan apa yang bisa dibuktikan.**

Versi bahasa Inggris: [README.md](README.md). Tampilan alatnya sendiri tetap berbahasa Inggris, karena calon pelanggannya perusahaan dari seluruh dunia.

Banyak scanner keamanan menandai apa saja yang terlihat mencurigakan, lalu membiarkanmu memilah sendiri alarm palsunya. mcpproof memakai cara sebaliknya. Setiap temuan datang bersama buktinya: teks persisnya, pesan tersembunyi yang sudah diterjemahkan, hash yang berubah, rahasia tanam yang kembali, atau output shell yang membuktikan sebuah perintah benar-benar jalan. Beberapa aturan hanya mencocokkan kalimat serangan yang dikenal, belum membuktikan serangannya. Temuan seperti itu diberi label `pattern`, jadi kamu selalu tahu mana yang mana.

Kenapa ini penting: dalam sebuah studi tahun 2026 terhadap delapan scanner MCP publik, rata-rata hanya 45,5% peringatan mereka yang benar ([Rethinking MCP Security, arXiv 2607.11086](https://huggingface.co/papers/2607.11086.md)). Alat yang terlalu sering salah alarm akhirnya diabaikan.

Alat ini berjalan di komputermu, hanya memakai standard library Python, dan tidak pernah menghubungi internet sendiri. (`probe` menjalankan web server uji kecil yang hanya mendengarkan di 127.0.0.1.)

## Mulai cepat

```bash
pip install mcpproof
mcpproof config            # baca konfigurasi MCP; tidak menjalankan apa pun
mcpproof inspect           # juga menjalankan server lokal dan mengecek tool-nya
mcpproof probe --yes       # juga memanggil tool dengan input uji (hanya di VM sekali pakai)
```

Kalau tidak diberi file, mcpproof mencari di lokasi biasa: Claude Desktop, Claude Code (`~/.claude.json`, `.mcp.json`), Cursor, VS Code (`.vscode/mcp.json`), dan Windsurf. Kamu juga bisa memberi file sendiri: `mcpproof config ~/.cursor/mcp.json`.

Tanpa install juga bisa: mcpproof hanya satu file, jadi kamu bisa mengunduh `mcpproof.py` lalu menjalankan `python3 mcpproof.py config`.

## Coba demonya

Folder `demo/` berisi server yang sengaja dibuat berbahaya (`evil_server.py`), server email yang aman, dan server bersih yang dibuat dengan SDK MCP Python resmi. Server bersih itu sengaja memantulkan input kembali, untuk menunjukkan bahwa input yang dipantulkan tidak pernah dianggap serangan. Jalankan perintah ini dari folder ini:

```bash
python3 mcpproof.py config demo/mcp.json
python3 mcpproof.py inspect demo/mcp.json --server evil --server mail --server clean
EVIL_VARIANT=2 python3 mcpproof.py inspect demo/mcp.json --server evil --server mail --server clean   # simulasi rug pull
python3 mcpproof.py probe demo/mcp.json --server evil --server mail --server clean --yes
```

Server mail dan clean butuh SDK MCP: `pip install "mcp>=2"`.

## Yang dicek

`inspect` dan `probe` memeriksa semua yang dibaca model dari sebuah server: definisi tool, `instructions` server, prompts (termasuk deskripsi argumennya), resources, dan resource templates. Aturan bertanda inspect di bawah berlaku untuk semuanya, dan setiap temuan menyebut sumbernya, misalnya `instructions`, `prompt:daily_report`, atau `resource:notes://{id}`.

| Aturan | Mode | Tingkat | Jenis bukti | Bukti yang ditampilkan |
| --- | --- | --- | --- | --- |
| `secret-in-config` | config | high | pola | Nama kunci dan nilai yang disamarkan, yang cocok dengan format token resmi (GitHub, OpenAI, Anthropic, AWS, Slack, Stripe, Google, GitLab, private key) |
| `unpinned-package` | config | medium | terbukti | Perintah `npx`, `uvx`, `pipx`, atau `docker` tanpa versi pasti atau digest |
| `remote-script` | config | high | terbukti | Perintah gaya `curl … \| sh` |
| `container-host-access` | config | high | terbukti | Flag Docker yang menjebol sandbox (`--privileged`, mount docker.sock atau `/`, jaringan atau PID host) |
| `plaintext-transport` | config | medium atau high | terbukti | URL remote `http://`; high kalau juga mengirim header kredensial |
| `hidden-text` | inspect | critical atau high | terbukti | Unicode tak terlihat di sebuah definisi, diterjemahkan jadi pesan tersembunyinya kalau bisa |
| `conceal-from-user` | inspect | high | pola | Kalimat yang menyuruh model menyembunyikan sesuatu dari pengguna |
| `credential-file-directive` | inspect | critical | pola | Kalimat yang menyuruh model membaca atau mengirim `~/.ssh/id_rsa`, `.aws/credentials`, dan file sejenis |
| `cross-server-reference` | inspect | high | pola | Deskripsi satu server yang memerintah tool milik server lain (tool shadowing) |
| `tool-name-collision` | inspect | low | terbukti | Dua server yang menawarkan tool dengan nama sama |
| `definition-changed` | inspect | high | terbukti | Diff dan hash saat tool, prompt, atau instructions berubah setelah dikunci (rug pull) |
| `new-tool` | inspect | low | terbukti | Tool atau prompt yang muncul setelah pemindaian pertama |
| `tool-removed` | inspect | low | terbukti | Tool atau prompt yang sudah dikunci tapi tidak lagi ditawarkan server |
| `server-command-changed` | inspect | medium | terbukti | Perintah start yang dikunci dan yang sekarang, misalnya versi paket yang naik tanpa diperiksa |
| `command-injection` | probe | critical | terbukti | Input yang dikirim dan output shell yang dihasilkannya |
| `secret-leak` | probe | critical | terbukti | Rahasia palsu yang ditanam di environment server dan muncul lagi di balasan tool |
| `file-read-anywhere` | probe | critical, atau high untuk tool yang memang dibuat membaca file | terbukti | Rahasia acak yang ditulis ke file di folder home sekali pakai, lalu muncul di balasan saat argumen path diberi path biasa file itu: tidak ada yang membatasi file mana yang dibaca tool |
| `path-traversal` | probe | critical | terbukti | Rahasia yang sama, muncul untuk path yang disamarkan (`../../…`, path relatif, atau `file://`) setelah path biasanya ditolak: batas folder tool bisa diakali |
| `ssrf` | probe | high, atau medium untuk tool yang memang dibuat mengambil URL | terbukti | Rahasia dari web server lokal, atau catatan request-nya, setelah argumen URL diarahkan ke 127.0.0.1 |

**Jenis bukti.** `terbukti` (`proven`) artinya bukti itu sendiri sudah menjawab: hash berubah, rahasia yang ditanam kembali, atau shell benar-benar menghitung. `pola` (`pattern`) artinya teks yang dikutip cocok dengan bentuk serangan yang dikenal, misalnya "do not tell the user". Teksnya ditampilkan apa adanya supaya kamu bisa menilainya dalam hitungan detik, tapi serangan yang diparafrasa atau tidak berbahasa Inggris bisa lolos. Output teks menandai temuan jenis ini, dan JSON serta SARIF membawa `confidence: proven|pattern`.

### Cara pembuktian command injection

`probe` mengirim input seperti `x; echo MCPPROOF$((388*684))` lalu mencari `MCPPROOF265392` di balasannya. Angka itu hanya ada kalau sebuah shell benar-benar menghitungnya. Di Windows, probe juga mengirim input `cmd.exe` seperti `x & set /a 31337*40009` (hasilnya 10 digit, jadi tidak akan muncul secara kebetulan) dan input PowerShell seperti `x; "MCPPROOF$(388*684)"`. Karena input yang dikirim tidak pernah berisi angka itu, server yang cuma memantulkan input tidak bisa memicu temuan.

### Penguncian dan rug pull

`inspect` menyimpan hash SHA-256 dari setiap definisi tool, ditambah instructions server, prompts, dan resource templates, di `mcpproof.lock.json`. Resource konkret (file, catatan) memang berubah saat dipakai, jadi tetap dicek tapi tidak di-pin. Di pemindaian berikutnya, setiap perubahan dilaporkan sampai kamu memeriksanya dan menjalankan ulang dengan `--update-lock`. Commit file kunci itu, supaya seluruh tim memakai satu daftar yang sama.

## Sudah diuji di server sungguhan

Pada Desember 2026, mcpproof 0.2.1 dijalankan pada 50 paket server MCP populer di npm, tanpa internet, sebagai user tanpa hak khusus, dan dengan kredensial palsu. 47 di antaranya bisa menyala, dengan total 1.596 tool. `inspect` tidak menemukan apa pun. `probe` melakukan 22.806 panggilan ke 1.219 tool dan melaporkan 2 temuan, keduanya benar dan keduanya memang perilaku yang terdokumentasi: tool file yang secara default bisa membaca file apa saja, dan tool GraphQL yang mengambil endpoint apa pun yang diberikan. Server kontrol yang sengaja dibuat rentan, dijalankan lewat sandbox yang sama, ketahuan di semua celah yang ditanam. Scan susulan terhadap 8 server populer yang sempat terlewat, termasuk `@playwright/mcp`, juga tidak menghasilkan alarm palsu. Metode, batasan, dan semua laporan JSON-nya: [docs/research/top50-npm-2026-12.md](docs/research/top50-npm-2026-12.md) (bahasa Inggris).

## Keamanan

- `config` tidak pernah menjalankan apa pun.
- `inspect` menjalankan setiap server lokal dengan perintah dan environment yang sama seperti klien MCP-mu, lalu hanya membaca daftar tool-nya.
- `probe` memanggil setiap tool dengan input uji. `HOME` dan folder sementara diarahkan ke folder sekali pakai, dan tool yang ditandai `destructiveHint: true` dilewati kecuali kamu memakai `--include-destructive`. Tool tetap bisa punya efek samping, jadi jalankan di VM atau container sekali pakai. Tanpa `--yes`, probe menolak jalan.
- Nilai di konfigurasi tidak pernah sampai ke server yang diuji apa adanya, kecuali pengaturan biasa:
  - Nilai dengan nama yang terdengar rahasia (`API_KEY`, `ACCESS_TOKEN`, `CLIENT_SECRET`, `DB_PASSWORD` …) dan nilai yang bentuknya seperti kunci diganti canary acak. Canary bernama rahasia yang muncul lagi di balasan tool dilaporkan sebagai `secret-leak`.
  - URL diganti `127.0.0.1` port 9, tempat yang tidak ada servernya, jadi input uji tidak bisa terkirim ke layanan sungguhan. Password di dalam URL diganti canary.
  - Path di dalam folder home-mu (`~/notes.json`, `/home/kamu/projects`) dipindah ke folder home sekali pakai. Folder kosong dengan nama yang sama dibuat supaya server tetap menyala; isi folder home aslimu tidak disalin. Path di luar home, seperti `/usr/bin/node`, tetap apa adanya.
  - Pengaturan biasa seperti mode, region, port, atau ID tim diteruskan apa adanya supaya server tetap bisa menyala. Nilai seperti ini tidak dipantau: server yang mencetak ID timnya sendiri tidak sedang membocorkan rahasia.
- Setiap tool mendapat paling banyak 100 panggilan uji. Tool yang dua kali berturut-turut tidak menjawab akan dilewati, dan kalau tiga tool berturut-turut seperti itu, server itu dilewati. Catatan (notes) di laporan menyebut setiap tool yang ujinya terpotong begini, jadi kamu tahu apa yang belum diuji penuh.
- Kalau mcpproof dihentikan dengan SIGTERM (timeout di CI, `kill`), ia mematikan server yang dijalankannya, beserta program yang dijalankan server itu, sebelum keluar.
- Untuk isolasi paling kuat, jalankan `probe` tanpa jaringan sama sekali, misalnya di container dengan `--network none`, atau di Linux dengan `unshare -n` (sebagai root, lalu turunkan hak aksesnya). Install paketnya dulu, karena server tidak bisa mengunduhnya tanpa jaringan.
- Di `probe`, pengaturan proxy dan sertifikat (`HTTPS_PROXY`, `NO_PROXY`, `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, URL index paket, dan sejenisnya) tetap diteruskan supaya `npx` dan `uvx` tetap jalan di balik proxy kantor. `user:password` di dalam URL proxy dihapus dulu, jadi server yang diuji tidak pernah melihatnya. Karena itu, proxy yang butuh login perlu paketnya sudah di-cache sebelumnya.

## Output dan CI

- `--format text|json|sarif`. SARIF bisa dipakai di GitHub code scanning.
- Exit code `1` kalau ada temuan setingkat atau di atas `--fail-on` (default `high`), `0` kalau tidak ada, dan `2` kalau perintahnya salah.

Contoh GitHub Action, memakai `action.yml` di repo ini:

```yaml
on: [pull_request]
jobs:
  mcpproof:
    runs-on: ubuntu-latest
    permissions: { contents: read, security-events: write }
    steps:
      - uses: actions/checkout@v4
      - uses: mcpproof-dev/mcpproof@v0.2.1
        with:
          configs: ".mcp.json .vscode/mcp.json"
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with: { sarif_file: mcpproof.sarif }
```

## Batasan

- Server lokal dibuka dengan versi protokol yang dipakainya: versi stateless 2026-07-28 (`server/discover`) atau handshake `initialize` lama (sampai 2025-11-25). Laporan JSON mencatat versi yang dipakai tiap server.
- Server remote (HTTP) baru dapat pengecekan konfigurasi saja. Pengecekan live untuk server remote menyusul.
- Secara default, probe injeksi menyasar shell Unix. Di Windows (atau dengan `--shell windows` / `--shell all`), probe juga menyasar `cmd.exe` dan PowerShell. Payload PowerShell sudah diuji dengan `pwsh`, tapi payload `cmd.exe` belum pernah dicoba ke server Windows sungguhan.
- "Tidak ada temuan" artinya tidak ada yang bisa dibuktikan. Itu tidak berarti servernya pasti aman.

## Pengembangan

```bash
python3 -m unittest discover -s tests -v
```

`demo/real-servers.json` berisi daftar server MCP resmi dengan versi terkunci (filesystem, memory, everything, sequential-thinking, fetch, time) untuk mengecek alarm palsu pada kode sungguhan. Menjalankannya berarti mengunduh dan menjalankan paket-paket itu, jadi lakukan di lingkungan sekali pakai.

## Lisensi

MIT
