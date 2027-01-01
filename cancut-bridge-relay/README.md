# CanCut Muse Bridge — relay produksi (Cloudflare Worker)

Relay mailbox HTTPS antara Muse dan CanCut di HP sean. HP membuka
koneksi keluar (long-poll), Muse mengantre command, hasil kembali lewat
relay. Relay tidak mengedit apa pun dan tidak menyimpan media.

**Status: kode + tes lokal selesai, belum di-deploy.** Deploy menunggu
sean menghubungkan Cloudflare ke Muse. Tidak ada akun/credential yang
dibuat oleh kode ini.

## Arsitektur

```
Muse helper --HTTPS--> Worker --> Durable Object (SQLite) <--long-poll-- CanCut
                          pairing, sesi, antrean, audit, rate limit
```

- Satu Durable Object SQLite-backed (`RelayMailbox`) memegang semua
  state: pairing, sesi, antrean command, audit, counter rate limit.
  Konsistensi kuat, long-poll dibangunkan seketika saat command masuk
  atau sesi di-stop/revoke. Alarm DO membersihkan pairing/sesi/command
  kedaluwarsa dan mempurge payload hasil sesudah TTL.
- Protokol sama persis dengan Gate 0 simulator
  (`~/workspace/cancut-bridge-prototype/`) dan client CanCut
  (`src/bridge.rs`, poll 25 detik): endpoint, field JSON, dan kode
  status tidak berubah. Satu perbaikan: status hasil `rejected` dari
  perangkat dipertahankan (simulator mengkoersinya jadi `error`).

## Endpoint

| Method | Path | Auth | Fungsi |
|---|---|---|---|
| GET | `/health` | — | cek relay hidup |
| POST | `/v1/pairings` | — (rate-limited) | CanCut buat kode pairing + device token |
| POST | `/v1/sessions` | kode pairing | Muse tukar kode jadi sesi + muse token |
| GET | `/v1/device/session` | device | CanCut menemukan sesi hasil pairing |
| POST | `/v1/sessions/{id}/commands` | muse | enqueue (202 / replay 200 / konflik 409) |
| GET | `/v1/sessions/{id}/next?timeout=N` | device | long-poll, maks 25 dtk (204 = kosong) |
| POST | `/v1/sessions/{id}/results` | device | hasil + revision_before/after |
| GET | `/v1/sessions/{id}/commands/{request_id}` | muse | status/hasil command |
| POST | `/v1/sessions/{id}/stop` | muse/device | Hentikan: batalkan antrean, tolak command baru (410) |
| POST | `/v1/sessions/{id}/revoke` | muse/device | cabut: semua gagal tertutup (403) |
| GET | `/v1/sessions/{id}/audit` | muse | audit tanpa token/payload |

## Keamanan & batas jujur

- **Relay bisa melihat isi command dan ringkasan timeline** yang lewat,
  karena belum ada enkripsi ujung-ke-ujung. Operator relay = pemilik
  akun Cloudflare sean sendiri, tapi tetap: jangan anggap relay buta.
  E2E adalah pekerjaan lanjutan sebelum dipakai orang lain.
- Kode pairing 12 karakter (~72 bit), sekali pakai, kedaluwarsa
  120 detik. Percobaan tukar kode dibatasi 15 per 10 menit per IP;
  pembuatan pairing 20 per jam per IP; semua request 600 per menit
  per IP. Maks 20 pairing dan 20 sesi aktif bersamaan.
- Token device/Muse dan kode pairing disimpan hanya sebagai hash
  SHA-256. Audit log hanya event/session/request/tool — tanpa token,
  kode, atau payload.
- Sesi kedaluwarsa 30 menit, project-scoped, izin per tool
  (`read/edit/delete/preview/transcript/export`) ditegakkan saat
  enqueue dan lagi di CanCut. Allowlist 25 command tetap ditegakkan
  di perangkat, bukan hanya relay.
- `expected_revision` yang basi ditolak 409 sebelum antre;
  `request_id` idempotent (replay payload sama = status lama,
  payload beda = 409).
- Batas payload: body command 256 KB, hasil 1 MB. Payload hasil
  dipurge 10 menit sesudah diterima (tombstone idempotency tetap
  sampai sesi berakhir). Command kedaluwarsa tidak pernah terkirim.
- Stop ≠ revoke: stop membatalkan antrean dan menolak command baru,
  hasil lama masih bisa dibaca; revoke memutus semua jalur kecuali
  baca audit dengan token Muse yang valid.

## Batas gratis Cloudflare (terverifikasi 1 Jan 2027 dari docs publik)

Docs connector Cloudflare di Muse butuh koneksi akun, jadi angka ini
dicek dari dokumentasi publik Cloudflare
(developers.cloudflare.com/durable-objects/platform/pricing dan
Workers limits):

- Workers Free: 100.000 request/hari per akun, 10 ms CPU per request
  (menunggu jaringan/long-poll tidak dihitung CPU).
- Durable Objects di Free: hanya SQLite-backed; 100.000 request/hari,
  13.000 GB-s durasi/hari, 5 juta rows read/hari, 100.000 rows
  written/hari, 5 GB storage total. Reset 00:00 UTC; lewat batas =
  error, bukan tagihan.
- Long-poll 25 detik membuat DO terjaga selama sesi aktif: durasi
  ditagih 128 MB per objek aktif, jadi 13.000 GB-s ≈ 28 jam-objek
  per hari. Satu sesi sean jauh di bawah itu; sesi dibatasi 30 menit
  dan foreground-only. Request DO juga terpakai tiap poll kosong
  (~2.880/hari bila poll terus-menerus), masih jauh dari 100.000.

## Deploy (setelah sean menghubungkan Cloudflare)

1. Sean menghubungkan akun Cloudflare ke Muse (connector Cloudflare).
2. Alger deploy Worker ini (`wrangler.toml` sudah siap: nama
   `cancut-muse-bridge-relay`, subdomain workers.dev, binding DO
   `RELAY`, migrasi SQLite `v1`). Tidak ada secret di file.
3. URL relay menjadi `https://cancut-muse-bridge-relay.<subdomain>.workers.dev`.
4. Cek `GET /health` harus menjawab `{"ok":true,...}`.

## Pemakaian

Di CanCut (APK Bridge): tab Agent → panel Muse Bridge → isi URL relay
di atas → pilih izin (read default; edit/delete/preview/transcript/
export terpisah) → **Hubungkan Muse** → kode pairing muncul.

Di Muse: helper menukar kode itu jadi sesi
(`muse_helper.py pair --code <kode>` dengan URL relay produksi),
lalu `get-timeline`, `edit`, `undo`, `stop` seperti Gate 0. Token
Muse hidup di Secure Vault lewat custom connector, tidak dicetak.

Gate HP Klein sebelum membuka 25 command: baca timeline via relay →
satu edit revision-guarded + undo → Hentikan membatalkan antrean →
pairing dicabut gagal tertutup. Empatnya di Pova sean.

## Tes lokal

```bash
npm test   # node --test, storage dimock, tanpa akun Cloudflare
```

6 tes: gate Klein (baca → edit revisi → undo), Hentikan/revoke,
izin + idempotency + status `rejected`, kedaluwarsa
pairing/command/sesi + purge payload, rate limit + batas payload,
token hanya tersimpan sebagai hash.
