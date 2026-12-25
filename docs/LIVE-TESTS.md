# Tes manual

Tes yang mengubah sistem atau butuh logout, jadi dijalankan sendiri. Semua dilakukan dengan NetWatch yang sudah terpasang di Program Files.

## 1. Karantina

1. Siapkan program percobaan (salinan curl, bukan file sistem):
   ```powershell
   New-Item -ItemType Directory -Force "$env:USERPROFILE\nw-test" | Out-Null; Copy-Item C:\Windows\System32\curl.exe "$env:USERPROFILE\nw-test\nwtest.exe"
   ```
   ```powershell
   & "$env:USERPROFILE\nw-test\nwtest.exe" -s -o NUL -w "%{http_code}`n" https://example.com
   ```
   Harus keluar `200`.
2. Di NetWatch, tab Connections, klik kanan `nwtest.exe`, pilih **Quarantine app…**, lalu setujui.
3. Ulangi perintah kedua. Sekarang harus gagal (`000`).
4. Buka Settings > Trusted > Quarantine, klik **Release**. Ulangi lagi: harus `200`.
5. Pastikan tidak ada aturan tersisa. Perintah ini tidak boleh menampilkan apa pun:
   ```powershell
   Get-NetFirewallRule -DisplayName "NetWatch quarantine*" -ErrorAction SilentlyContinue
   ```
6. Hapus folder percobaan:
   ```powershell
   Remove-Item "$env:USERPROFILE\nw-test" -Recurse
   ```

## 2. Cek reputasi file

1. Settings > **File reputation check** > Defender. Tunggu ada app yang ditandai Suspicious atau Unusual, lalu cari `hash_check` di log hari ini:
   ```powershell
   Select-String '"hash_check' "C:\ProgramData\NetWatch\logs\connections-$(Get-Date -Format yyyy-MM-dd).jsonl" | Select-Object -Last 5
   ```
   Hasil yang benar berisi `Clean` atau `Malicious`. `Failed` berarti pengecekan tidak jalan, dan alasannya tertulis di situ.
2. Untuk VirusTotal: salin API key dari profil VirusTotal, pilih VirusTotal, klik **Paste key**. Yang dikirim hanya hash. Cek log dengan perintah yang sama.

## 3. Start with Windows dan logout

1. Nyalakan Settings > **Start with Windows**. Kalau switch balik ke mati, akan muncul pesan alasannya.
2. Logout, lalu login lagi. NetWatch harus muncul di tray tanpa prompt UAC dan tanpa pertanyaan apa pun.
3. Cek data sebelum logout tetap ada: buka tab Log dan cari koneksi dari beberapa detik sebelum logout.
4. Matikan lagi switch-nya kalau tidak mau dipakai.
