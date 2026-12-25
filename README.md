# FitTakip — Spor Salonu Üyelik ve Takip Sistemi (v1.0)

Sistem Analizi ve Tasarımı 1 (MBIL 211) Final Projesi web uygulaması.
Geliştirici: Bahri Mert İnceboy (20251129044)

## Dosya Yapısı
- `index.html` — Giriş/Kayıt, Yönetici Paneli ve Üye Paneli arayüzleri
- `styles.css` — Masaüstü ve mobil uyumlu modern tasarım (360px–1440px+)
- `app.js` — SHA-256 parola doğrulama, rol tabanlı yönlendirme ve CRUD işlemleri (`localStorage`)

## Veri Modeli (Vize Şemasıyla Uyumlu)
- `Uyeler` (`UyeID`, `AdSoyad`, `Telefon`, `Eposta`, `SifreHash`, `PaketID`, `BaslangicTarihi`, `BitisTarihi`, `Durum`)
- `Paketler` (`PaketID`, `PaketAdi`, `SureGun`, `Ucret`, `Aciklama`)
- `Odemeler` (`OdemeID`, `UyeID`, `Tutar`, `OdemeTarihi`, `OdemeTuru`, `Aciklama`)
- `Programlar` (`ProgramID`, `UyeID`, `Gun`, `HareketAdi`, `SetSayisi`, `TekrarSayisi`)

## Kurulum ve Yerel Çalıştırma
1. ZIP dosyasını bir klasöre çıkartın.
2. `index.html` dosyasını doğrudan tarayıcıda açın (veya VS Code Live Server ile çalıştırın).
3. Yeni üye oluşturmak için giriş ekranındaki **Üye Kaydı** sekmesini kullanabilirsiniz.

## Yönetici Parolası Güvenliği (Önemli!)
**Yönetici parolanızı sunuma, videoya veya teslim formuna kesinlikle yazmayın.**
Kendi belirlediğiniz güçlü bir parolanın SHA-256 özetini üretmek için tarayıcı konsolunda (F12 → Console) şu satırı çalıştırın:

```js
sha256Hex("BURAYA_KENDI_GUCLU_PAROLANIZ").then(console.log)
```

Çıkan 64 karakterlik özeti `app.js` dosyasındaki `DEFAULT_ADMIN_HASH` sabitiyle değiştirin. (Giriş yaptıktan sonra **Rapor ve Ayarlar** sekmesinden de değiştirebilirsiniz.)

Yönetici e-posta adresi: `yonetici@fittakip.local`

## Canlıya Alma (Vercel / GitHub Pages)
1. Bu klasörü yeni bir GitHub deposuna yükleyin (ör. `fittakip-spor-salonu`).
2. **GitHub Pages** için: Repo → Settings → Pages → Source: `main` / `/ (root)` → Save.
3. **Vercel** için: New Project → repoyu seçin → Framework: `Other` → Deploy.
4. Oluşan `https://...` adresini final notları açıklanana kadar aktif tutun.
