/* =====================================================================
 * FitTakip — Spor Salonu Üyelik ve Takip Sistemi (v1.0)
 * Sistem Analizi ve Tasarımı 1 (MBIL 211) Final Projesi
 * Veri Modeli (Vize Şeması): Uyeler, Paketler, Odemeler, Programlar
 * Depolama: Tarayıcı localStorage + SHA-256 parola özeti
 * ===================================================================== */

const STORAGE_KEY = "fittakip_db_v1";
const SESSION_KEY = "fittakip_session_v1";
const DAYS_OF_WEEK = ["Pazartesi", "Salı", "Çarşamba", "Perşembe", "Cuma", "Cumartesi", "Pazar"];

// ÖNEMLİ: Yayına almadan önce README.md dosyasındaki adımla kendi SHA-256 yönetici parola özetinizi yazın.
// Yönetici parolasını sunuma, videoya veya teslim formuna kesinlikle yazmayın.
const DEFAULT_ADMIN_EMAIL = "yonetici@fittakip.local";
const DEFAULT_ADMIN_HASH = "c6fdba3c4b8bb4aa5fa474c8293f30d48ab4575695d5752cfabfe42900dce08b";
const SEED_MEMBER_HASH = "29bc5080e9eb579d3251574dfc02baeb6a7a0d63567d2755b3e018202b7381ed";

/* ---------- YARDIMCI TARİH & FORMAT ---------- */
function todayISO() {
  const d = new Date();
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, "0");
  const day = String(d.getDate()).padStart(2, "0");
  return `${y}-${m}-${day}`;
}

function addDaysISO(baseISO, days) {
  const [y, m, d] = baseISO.split("-").map(Number);
  const dt = new Date(y, m - 1, d);
  dt.setDate(dt.getDate() + Number(days));
  const yy = dt.getFullYear();
  const mm = String(dt.getMonth() + 1).padStart(2, "0");
  const dd = String(dt.getDate()).padStart(2, "0");
  return `${yy}-${mm}-${dd}`;
}

function diffDaysFromToday(targetISO) {
  const [ty, tm, td] = todayISO().split("-").map(Number);
  const [ey, em, ed] = targetISO.split("-").map(Number);
  const t = Date.UTC(ty, tm - 1, td);
  const e = Date.UTC(ey, em - 1, ed);
  return Math.round((e - t) / 86400000);
}

function formatDateTR(iso) {
  if (!iso || !iso.includes("-")) return "-";
  const [y, m, d] = iso.split("-");
  return `${d}.${m}.${y}`;
}

function formatCurrency(val) {
  const n = Number(val) || 0;
  return new Intl.NumberFormat("tr-TR", { maximumFractionDigits: 0 }).format(n) + " ₺";
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/* ---------- GÜVENLİ SHA-256 (Web Crypto + file:// Fallback) ---------- */
async function sha256Hex(message) {
  if (window.crypto && window.crypto.subtle) {
    const data = new TextEncoder().encode(message);
    const hashBuffer = await window.crypto.subtle.digest("SHA-256", data);
    return Array.from(new Uint8Array(hashBuffer)).map(b => b.toString(16).padStart(2, "0")).join("");
  }
  // Saf JS SHA-256 (file:// üzerinde HTTPS olmadan da çalışması için)
  function rr(n, x) { return (x >>> n) | (x << (32 - n)); }
  const K = [
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
  ];
  const bytes = Array.from(new TextEncoder().encode(message));
  const bitLen = bytes.length * 8;
  bytes.push(0x80);
  while ((bytes.length % 64) !== 56) bytes.push(0);
  for (let i = 7; i >= 0; i--) bytes.push((i < 4 ? (bitLen >>> (i * 8)) : Math.floor(bitLen / Math.pow(2, i * 8))) & 0xff);
  let H = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  for (let i = 0; i < bytes.length; i += 64) {
    const W = new Array(64);
    for (let t = 0; t < 16; t++) {
      W[t] = (bytes[i + t*4] << 24) | (bytes[i + t*4 + 1] << 16) | (bytes[i + t*4 + 2] << 8) | bytes[i + t*4 + 3];
    }
    for (let t = 16; t < 64; t++) {
      const s0 = rr(7, W[t-15]) ^ rr(18, W[t-15]) ^ (W[t-15] >>> 3);
      const s1 = rr(17, W[t-2]) ^ rr(19, W[t-2]) ^ (W[t-2] >>> 10);
      W[t] = (W[t-16] + s0 + W[t-7] + s1) >>> 0;
    }
    let [a,b,c,d,e,f,g,h] = H;
    for (let t = 0; t < 64; t++) {
      const S1 = rr(6, e) ^ rr(11, e) ^ rr(25, e);
      const ch = (e & f) ^ ((~e) & g);
      const T1 = (h + S1 + ch + K[t] + W[t]) >>> 0;
      const S0 = rr(2, a) ^ rr(13, a) ^ rr(22, a);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const T2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + T1) >>> 0; d = c; c = b; b = a; a = (T1 + T2) >>> 0;
    }
    H = [(H[0]+a)>>>0,(H[1]+b)>>>0,(H[2]+c)>>>0,(H[3]+d)>>>0,(H[4]+e)>>>0,(H[5]+f)>>>0,(H[6]+g)>>>0,(H[7]+h)>>>0];
  }
  return H.map(x => x.toString(16).padStart(8, "0")).join("");
}

/* ---------- VARSAYILAN ÖRNEK VERİTABANI (VİZE ŞEMASI) ---------- */
function createSeedDB() {
  const t = todayISO();
  return {
    meta: {
      adminEmail: DEFAULT_ADMIN_EMAIL,
      adminPasswordHash: DEFAULT_ADMIN_HASH,
      adminName: "Salon Yöneticisi"
    },
    Paketler: [
      { PaketID: 1, PaketAdi: "1 Aylık Standart", SureGun: 30, Ucret: 1200, Aciklama: "Tüm salon ekipmanlarına sınırsız erişim" },
      { PaketID: 2, PaketAdi: "3 Aylık Avantaj", SureGun: 90, Ucret: 3200, Aciklama: "3 ay kesintisiz üyelik ve başlangıç programı" },
      { PaketID: 3, PaketAdi: "6 Aylık Gold", SureGun: 180, Ucret: 5800, Aciklama: "Kişisel antrenman takibi ve vücut analizi dahil" },
      { PaketID: 4, PaketAdi: "12 Aylık Platinum", SureGun: 365, Ucret: 10500, Aciklama: "Yıllık en avantajlı paket + öncelikli destek" }
    ],
    Uyeler: [
      { UyeID: 1, AdSoyad: "Ahmet Kaya", Telefon: "0532 411 22 33", Eposta: "ahmet.kaya@ornek.com", SifreHash: SEED_MEMBER_HASH, PaketID: 2, BaslangicTarihi: addDaysISO(t, -45), BitisTarihi: addDaysISO(t, 45), Durum: "Aktif" },
      { UyeID: 2, AdSoyad: "Zeynep Demir", Telefon: "0541 822 10 45", Eposta: "zeynep.demir@ornek.com", SifreHash: SEED_MEMBER_HASH, PaketID: 3, BaslangicTarihi: addDaysISO(t, -60), BitisTarihi: addDaysISO(t, 120), Durum: "Aktif" },
      { UyeID: 3, AdSoyad: "Emre Şahin", Telefon: "0505 334 90 12", Eposta: "emre.sahin@ornek.com", SifreHash: SEED_MEMBER_HASH, PaketID: 1, BaslangicTarihi: addDaysISO(t, -26), BitisTarihi: addDaysISO(t, 4), Durum: "Aktif" },
      { UyeID: 4, AdSoyad: "Elif Aydın", Telefon: "0536 778 44 09", Eposta: "elif.aydin@ornek.com", SifreHash: SEED_MEMBER_HASH, PaketID: 1, BaslangicTarihi: addDaysISO(t, -38), BitisTarihi: addDaysISO(t, -8), Durum: "Aktif" },
      { UyeID: 5, AdSoyad: "Burak Çelik", Telefon: "0553 601 32 78", Eposta: "burak.celik@ornek.com", SifreHash: SEED_MEMBER_HASH, PaketID: 4, BaslangicTarihi: addDaysISO(t, -100), BitisTarihi: addDaysISO(t, 265), Durum: "Aktif" },
      { UyeID: 6, AdSoyad: "Selin Arslan", Telefon: "0544 912 65 20", Eposta: "selin.arslan@ornek.com", SifreHash: SEED_MEMBER_HASH, PaketID: 2, BaslangicTarihi: addDaysISO(t, -40), BitisTarihi: addDaysISO(t, 50), Durum: "Donduruldu" }
    ],
    Odemeler: [
      { OdemeID: 1, UyeID: 1, Tutar: 3200, OdemeTarihi: addDaysISO(t, -45), OdemeTuru: "Kredi Kartı", Aciklama: "3 Aylık Avantaj paketi" },
      { OdemeID: 2, UyeID: 2, Tutar: 5800, OdemeTarihi: addDaysISO(t, -60), OdemeTuru: "Havale/EFT", Aciklama: "6 Aylık Gold paketi" },
      { OdemeID: 3, UyeID: 3, Tutar: 1200, OdemeTarihi: addDaysISO(t, -26), OdemeTuru: "Nakit", Aciklama: "1 Aylık Standart paketi" },
      { OdemeID: 4, UyeID: 4, Tutar: 1200, OdemeTarihi: addDaysISO(t, -38), OdemeTuru: "Kredi Kartı", Aciklama: "1 Aylık Standart paketi" },
      { OdemeID: 5, UyeID: 5, Tutar: 10500, OdemeTarihi: addDaysISO(t, -100), OdemeTuru: "Havale/EFT", Aciklama: "12 Aylık Platinum yıllık ödeme" },
      { OdemeID: 6, UyeID: 6, Tutar: 3200, OdemeTarihi: addDaysISO(t, -40), OdemeTuru: "Kredi Kartı", Aciklama: "3 Aylık Avantaj paketi" }
    ],
    Programlar: [
      { ProgramID: 1, UyeID: 1, Gun: "Pazartesi", HareketAdi: "Bench Press", SetSayisi: 4, TekrarSayisi: "10" },
      { ProgramID: 2, UyeID: 1, Gun: "Pazartesi", HareketAdi: "Incline Dumbbell Fly", SetSayisi: 3, TekrarSayisi: "12" },
      { ProgramID: 3, UyeID: 1, Gun: "Pazartesi", HareketAdi: "Triceps Pushdown", SetSayisi: 3, TekrarSayisi: "12-15" },
      { ProgramID: 4, UyeID: 1, Gun: "Çarşamba", HareketAdi: "Lat Pulldown", SetSayisi: 4, TekrarSayisi: "10-12" },
      { ProgramID: 5, UyeID: 1, Gun: "Çarşamba", HareketAdi: "Seated Cable Row", SetSayisi: 3, TekrarSayisi: "12" },
      { ProgramID: 6, UyeID: 1, Gun: "Cuma", HareketAdi: "Squat", SetSayisi: 4, TekrarSayisi: "10" },
      { ProgramID: 7, UyeID: 1, Gun: "Cuma", HareketAdi: "Romanian Deadlift", SetSayisi: 3, TekrarSayisi: "10" },
      { ProgramID: 8, UyeID: 2, Gun: "Salı", HareketAdi: "Goblet Squat", SetSayisi: 3, TekrarSayisi: "15" },
      { ProgramID: 9, UyeID: 2, Gun: "Salı", HareketAdi: "Plank", SetSayisi: 3, TekrarSayisi: "45 sn" },
      { ProgramID: 10, UyeID: 2, Gun: "Perşembe", HareketAdi: "Dumbbell Shoulder Press", SetSayisi: 3, TekrarSayisi: "12" },
      { ProgramID: 11, UyeID: 2, Gun: "Cumartesi", HareketAdi: "Eğimli Yürüyüş Bandı", SetSayisi: 1, TekrarSayisi: "30 dk" },
      { ProgramID: 12, UyeID: 5, Gun: "Pazartesi", HareketAdi: "Barbell Deadlift", SetSayisi: 4, TekrarSayisi: "6-8" },
      { ProgramID: 13, UyeID: 5, Gun: "Çarşamba", HareketAdi: "Barbell Bench Press", SetSayisi: 4, TekrarSayisi: "8" }
    ]
  };
}

let db = loadDB();
let session = loadSession();
let currentAdminPage = "dashboard";
let currentMemberTab = "overview";

function loadDB() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw) return JSON.parse(raw);
  } catch (_) {}
  const seed = createSeedDB();
  localStorage.setItem(STORAGE_KEY, JSON.stringify(seed));
  return seed;
}

function saveDB() {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(db));
}

function loadSession() {
  try {
    const raw = localStorage.getItem(SESSION_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch (_) { return null; }
}

function saveSession(obj) {
  session = obj;
  if (obj) localStorage.setItem(SESSION_KEY, JSON.stringify(obj));
  else localStorage.removeItem(SESSION_KEY);
}

function nextId(arr, key) {
  if (!arr.length) return 1;
  return Math.max(...arr.map(x => Number(x[key]) || 0)) + 1;
}

function getPackageById(id) {
  return db.Paketler.find(p => Number(p.PaketID) === Number(id)) || null;
}

function getMemberById(id) {
  return db.Uyeler.find(u => Number(u.UyeID) === Number(id)) || null;
}

function computeMemberState(member) {
  const daysLeft = diffDaysFromToday(member.BitisTarihi);
  if (member.Durum === "Donduruldu") {
    return { label: "Donduruldu", cls: "donduruldu", daysLeft };
  }
  if (daysLeft < 0) {
    return { label: "Süresi Doldu", cls: "doldu", daysLeft };
  }
  if (daysLeft <= 7) {
    return { label: "Yaklaşıyor", cls: "yaklasiyor", daysLeft };
  }
  return { label: "Aktif", cls: "aktif", daysLeft };
}

/* ---------- TOAST & MODAL ---------- */
function toast(msg, type = "success") {
  const c = document.getElementById("toast-container");
  const el = document.createElement("div");
  el.className = `toast ${type}`;
  el.textContent = msg;
  c.appendChild(el);
  setTimeout(() => { el.remove(); }, 3400);
}

function openModal(title, htmlContent, onReady) {
  document.getElementById("modal-title").textContent = title;
  const body = document.getElementById("modal-body");
  body.innerHTML = htmlContent;
  document.getElementById("modal-overlay").classList.remove("hidden");
  if (typeof onReady === "function") onReady(body);
}

function closeModal() {
  document.getElementById("modal-overlay").classList.add("hidden");
  document.getElementById("modal-body").innerHTML = "";
}

function confirmAction(title, message, confirmLabel, onConfirm) {
  openModal(title, `
    <p style="margin-bottom:1rem;color:#334155;">${escapeHtml(message)}</p>
    <div class="modal-actions">
      <button type="button" class="btn btn-outline" id="confirm-cancel">Vazgeç</button>
      <button type="button" class="btn btn-danger" id="confirm-ok">${escapeHtml(confirmLabel)}</button>
    </div>
  `, (body) => {
    body.querySelector("#confirm-cancel").addEventListener("click", closeModal);
    body.querySelector("#confirm-ok").addEventListener("click", () => {
      closeModal();
      onConfirm();
    });
  });
}

/* ---------- GÖRÜNÜM YÖNLENDİRME ---------- */
function routeApp() {
  const authView = document.getElementById("auth-view");
  const adminView = document.getElementById("admin-view");
  const memberView = document.getElementById("member-view");

  authView.classList.add("hidden");
  adminView.classList.add("hidden");
  memberView.classList.add("hidden");

  if (!session) {
    authView.classList.remove("hidden");
    populateRegisterPackages();
    return;
  }

  if (session.role === "admin") {
    adminView.classList.remove("hidden");
    document.getElementById("admin-user-name").textContent = db.meta.adminName;
    document.getElementById("admin-user-email").textContent = db.meta.adminEmail;
    switchAdminPage(currentAdminPage);
    return;
  }

  const member = getMemberById(session.memberId);
  if (!member) {
    saveSession(null);
    authView.classList.remove("hidden");
    populateRegisterPackages();
    return;
  }
  memberView.classList.remove("hidden");
  renderMemberView(member);
}

/* ---------- KİMLİK DOĞRULAMA (GİRİŞ / KAYIT) ---------- */
function showAuthAlert(msg, type = "error") {
  const el = document.getElementById("auth-alert");
  el.textContent = msg;
  el.className = `alert ${type}`;
}

function hideAuthAlert() {
  document.getElementById("auth-alert").className = "alert hidden";
}

function populateRegisterPackages() {
  const sel = document.getElementById("reg-package");
  sel.innerHTML = db.Paketler.map(p =>
    `<option value="${p.PaketID}">${escapeHtml(p.PaketAdi)} (${p.SureGun} Gün - ${formatCurrency(p.Ucret)})</option>`
  ).join("");
  updateRegPackageSummary();
}

function updateRegPackageSummary() {
  const sel = document.getElementById("reg-package");
  const pkg = getPackageById(sel.value);
  const strip = document.getElementById("reg-package-summary");
  if (!pkg) {
    strip.textContent = "Şu anda tanımlı üyelik paketi bulunmuyor.";
    return;
  }
  const start = todayISO();
  const end = addDaysISO(start, pkg.SureGun);
  strip.textContent = `Seçilen paket: ${pkg.PaketAdi} • Tutar: ${formatCurrency(pkg.Ucret)} • Tahmini bitiş: ${formatDateTR(end)}`;
}

function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function isValidPhone(phone) {
  const digits = phone.replace(/\D/g, "");
  return digits.length >= 10 && digits.length <= 12;
}

document.querySelectorAll(".auth-tab").forEach(tab => {
  tab.addEventListener("click", () => {
    hideAuthAlert();
    document.querySelectorAll(".auth-tab").forEach(t => {
      t.classList.remove("active");
      t.setAttribute("aria-selected", "false");
    });
    tab.classList.add("active");
    tab.setAttribute("aria-selected", "true");
    const target = tab.dataset.authTab;
    document.getElementById("login-form").classList.toggle("hidden", target !== "login");
    document.getElementById("register-form").classList.toggle("hidden", target !== "register");
  });
});

document.getElementById("reg-package").addEventListener("change", updateRegPackageSummary);

document.getElementById("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  hideAuthAlert();
  const email = document.getElementById("login-email").value.trim().toLowerCase();
  const password = document.getElementById("login-password").value;

  if (!email || !password) {
    showAuthAlert("Lütfen e-posta ve parola alanlarını doldurunuz.");
    return;
  }
  if (!isValidEmail(email)) {
    showAuthAlert("Geçerli bir e-posta adresi giriniz.");
    return;
  }

  const pwHash = await sha256Hex(password);

  // Yönetici kontrolü
  if (email === db.meta.adminEmail.toLowerCase()) {
    if (pwHash === db.meta.adminPasswordHash) {
      document.getElementById("login-password").value = "";
      saveSession({ role: "admin" });
      currentAdminPage = "dashboard";
      toast("Yönetici paneline giriş yapıldı.");
      routeApp();
    } else {
      showAuthAlert("E-posta veya parola hatalı.");
    }
    return;
  }

  // Üye kontrolü
  const member = db.Uyeler.find(u => (u.Eposta || "").toLowerCase() === email);
  if (!member || member.SifreHash !== pwHash) {
    showAuthAlert("E-posta veya parola hatalı.");
    return;
  }

  document.getElementById("login-password").value = "";
  saveSession({ role: "member", memberId: member.UyeID });
  currentMemberTab = "overview";
  toast(`Hoş geldiniz, ${member.AdSoyad}!`);
  routeApp();
});

document.getElementById("register-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  hideAuthAlert();
  const name = document.getElementById("reg-name").value.trim();
  const phone = document.getElementById("reg-phone").value.trim();
  const pkgId = Number(document.getElementById("reg-package").value);
  const email = document.getElementById("reg-email").value.trim().toLowerCase();
  const pw = document.getElementById("reg-password").value;
  const pw2 = document.getElementById("reg-password-confirm").value;

  if (!name || !phone || !email || !pw || !pw2) {
    showAuthAlert("Lütfen tüm kayıt alanlarını doldurunuz.");
    return;
  }
  if (name.length < 3) {
    showAuthAlert("Ad soyad en az 3 karakter olmalıdır.");
    return;
  }
  if (!isValidPhone(phone)) {
    showAuthAlert("Geçerli bir telefon numarası giriniz (en az 10 rakam).");
    return;
  }
  if (!isValidEmail(email)) {
    showAuthAlert("Geçerli bir e-posta adresi giriniz.");
    return;
  }
  if (pw.length < 6) {
    showAuthAlert("Parola en az 6 karakter olmalıdır.");
    return;
  }
  if (pw !== pw2) {
    showAuthAlert("Girilen parolalar birbiriyle eşleşmiyor.");
    return;
  }
  if (email === db.meta.adminEmail.toLowerCase() || db.Uyeler.some(u => (u.Eposta || "").toLowerCase() === email)) {
    showAuthAlert("Bu e-posta adresi zaten sistemde kayıtlı.");
    return;
  }

  const pkg = getPackageById(pkgId);
  if (!pkg) {
    showAuthAlert("Lütfen geçerli bir üyelik paketi seçiniz.");
    return;
  }

  const start = todayISO();
  const end = addDaysISO(start, pkg.SureGun);
  const newMemberId = nextId(db.Uyeler, "UyeID");
  const pwHash = await sha256Hex(pw);

  db.Uyeler.push({
    UyeID: newMemberId,
    AdSoyad: name,
    Telefon: phone,
    Eposta: email,
    SifreHash: pwHash,
    PaketID: pkg.PaketID,
    BaslangicTarihi: start,
    BitisTarihi: end,
    Durum: "Aktif"
  });

  db.Odemeler.push({
    OdemeID: nextId(db.Odemeler, "OdemeID"),
    UyeID: newMemberId,
    Tutar: pkg.Ucret,
    OdemeTarihi: start,
    OdemeTuru: "Kredi Kartı",
    Aciklama: `Online kayıt — ${pkg.PaketAdi}`
  });

  assignStarterProgram(newMemberId);
  saveDB();

  e.target.reset();
  saveSession({ role: "member", memberId: newMemberId });
  currentMemberTab = "overview";
  toast("Üyelik kaydınız oluşturuldu!");
  routeApp();
});

/* ---------- YÖNETİCİ NAVİGASYON ---------- */
const PAGE_META = {
  dashboard: { title: "Özet Paneli", sub: "Salon genel görünümü ve anlık üyelik durumu" },
  members: { title: "Üye Yönetimi", sub: "Üye ekleme, düzenleme, silme, filtreleme ve dışa aktarım" },
  packages: { title: "Paket Yönetimi", sub: "1, 3, 6, 12 aylık ve özel üyelik paketleri" },
  payments: { title: "Ödeme Takibi", sub: "Tahsilat kayıtları ve otomatik süre uzatma" },
  programs: { title: "Antrenman Programı", sub: "Üye bazlı haftalık egzersiz ataması" },
  reports: { title: "Rapor ve Ayarlar", sub: "Özet rapor, parola güncelleme ve veri yedeği" }
};

function switchAdminPage(page) {
  currentAdminPage = page;
  document.querySelectorAll(".nav-item").forEach(btn => {
    btn.classList.toggle("active", btn.dataset.adminPage === page);
  });
  document.querySelectorAll(".admin-page").forEach(sec => {
    sec.classList.toggle("hidden", sec.id !== `admin-page-${page}`);
  });
  const meta = PAGE_META[page] || PAGE_META.dashboard;
  document.getElementById("admin-page-title").textContent = meta.title;
  document.getElementById("admin-page-subtitle").textContent = meta.sub;
  closeMobileSidebar();

  if (page === "dashboard") renderDashboard();
  if (page === "members") renderMembersPage();
  if (page === "packages") renderPackagesPage();
  if (page === "payments") renderPaymentsPage();
  if (page === "programs") renderProgramsPage();
  if (page === "reports") renderReportsPage();
}

document.querySelectorAll(".nav-item").forEach(btn => {
  btn.addEventListener("click", () => switchAdminPage(btn.dataset.adminPage));
});
document.querySelectorAll("[data-goto-page]").forEach(btn => {
  btn.addEventListener("click", () => switchAdminPage(btn.dataset.gotoPage));
});

function closeMobileSidebar() {
  document.getElementById("admin-sidebar").classList.remove("open");
  document.getElementById("sidebar-backdrop").classList.add("hidden");
}
document.getElementById("mobile-menu-btn").addEventListener("click", () => {
  document.getElementById("admin-sidebar").classList.add("open");
  document.getElementById("sidebar-backdrop").classList.remove("hidden");
});
document.getElementById("sidebar-backdrop").addEventListener("click", closeMobileSidebar);

document.getElementById("admin-logout-btn").addEventListener("click", () => {
  saveSession(null);
  toast("Çıkış yapıldı.");
  routeApp();
});
document.getElementById("member-logout-btn").addEventListener("click", () => {
  saveSession(null);
  toast("Çıkış yapıldı.");
  routeApp();
});
document.getElementById("quick-add-member-btn").addEventListener("click", () => openMemberModal());

/* ---------- 1. ÖZET PANELİ ---------- */
function renderDashboard() {
  const states = db.Uyeler.map(u => ({ u, s: computeMemberState(u) }));
  const activeCount = states.filter(x => x.s.label === "Aktif" || x.s.label === "Yaklaşıyor").length;
  const expiringCount = states.filter(x => x.s.label === "Yaklaşıyor").length;
  const expiredCount = states.filter(x => x.s.label === "Süresi Doldu").length;
  const frozenCount = states.filter(x => x.s.label === "Donduruldu").length;
  const totalRevenue = db.Odemeler.reduce((acc, p) => acc + (Number(p.Tutar) || 0), 0);

  document.getElementById("admin-kpi-grid").innerHTML = `
    <div class="kpi-card accent-teal">
      <span class="kpi-label">Aktif Üye</span>
      <span class="kpi-value">${activeCount}</span>
      <span class="kpi-foot">Toplam ${db.Uyeler.length} kayıt (${frozenCount} donduruldu)</span>
    </div>
    <div class="kpi-card accent-amber">
      <span class="kpi-label">Yaklaşan Bitiş</span>
      <span class="kpi-value">${expiringCount}</span>
      <span class="kpi-foot">Önümüzdeki 7 gün içinde</span>
    </div>
    <div class="kpi-card accent-red">
      <span class="kpi-label">Süresi Dolan</span>
      <span class="kpi-value">${expiredCount}</span>
      <span class="kpi-foot">Yenileme bekleyen üyelik</span>
    </div>
    <div class="kpi-card accent-blue">
      <span class="kpi-label">Toplam Tahsilat</span>
      <span class="kpi-value">${formatCurrency(totalRevenue)}</span>
      <span class="kpi-foot">${db.Odemeler.length} ödeme kaydı</span>
    </div>
  `;

  // Paket dağılımı
  const pkgCounts = db.Paketler.map(p => ({
    name: p.PaketAdi,
    count: db.Uyeler.filter(u => Number(u.PaketID) === Number(p.PaketID)).length
  }));
  const maxPkg = Math.max(1, ...pkgCounts.map(x => x.count));
  document.getElementById("chart-packages").innerHTML = pkgCounts.length
    ? pkgCounts.map(x => `
      <div class="bar-row">
        <div class="bar-meta"><span>${escapeHtml(x.name)}</span><span>${x.count} üye</span></div>
        <div class="bar-track"><div class="bar-fill" style="width:${Math.round((x.count / maxPkg) * 100)}%"></div></div>
      </div>
    `).join("")
    : `<div class="empty-state">Henüz paket bulunmuyor.</div>`;

  // Ödeme türü dağılımı
  const types = ["Kredi Kartı", "Havale/EFT", "Nakit"];
  const typeTotals = types.map(tp => ({
    name: tp,
    total: db.Odemeler.filter(o => o.OdemeTuru === tp).reduce((s, o) => s + Number(o.Tutar || 0), 0)
  }));
  const maxPay = Math.max(1, ...typeTotals.map(x => x.total));
  document.getElementById("chart-payment-types").innerHTML = typeTotals.map(x => `
    <div class="bar-row">
      <div class="bar-meta"><span>${escapeHtml(x.name)}</span><span>${formatCurrency(x.total)}</span></div>
      <div class="bar-track"><div class="bar-fill" style="width:${Math.round((x.total / maxPay) * 100)}%"></div></div>
    </div>
  `).join("");

  // Yaklaşan ve süresi dolanlar
  const urgent = states
    .filter(x => x.s.label === "Yaklaşıyor" || x.s.label === "Süresi Doldu")
    .sort((a, b) => a.s.daysLeft - b.s.daysLeft);

  const listEl = document.getElementById("expiring-members-list");
  if (!urgent.length) {
    listEl.innerHTML = `<div class="empty-state">Süresi yaklaşan veya dolan üye bulunmuyor.</div>`;
    return;
  }
  listEl.innerHTML = urgent.map(({ u, s }) => {
    const pkg = getPackageById(u.PaketID);
    const dayText = s.daysLeft < 0 ? `${Math.abs(s.daysLeft)} gün geçti` : `${s.daysLeft} gün kaldı`;
    return `
      <div class="list-row">
        <div>
          <strong>${escapeHtml(u.AdSoyad)}</strong>
          <div class="list-row-meta">${escapeHtml(pkg ? pkg.PaketAdi : "Paket Silindi")} • Bitiş: ${formatDateTR(u.BitisTarihi)}</div>
        </div>
        <div class="action-group">
          <span class="badge ${s.cls}">${dayText}</span>
          <button type="button" class="btn btn-primary btn-xs" onclick="openPaymentModal(null, ${u.UyeID})">Yenile / Ödeme Al</button>
        </div>
      </div>
    `;
  }).join("");
}

/* ---------- 2. ÜYELER (CRUD + FİLTRE + CSV) ---------- */
function renderMembersPage() {
  const pkgFilter = document.getElementById("member-package-filter");
  const currentVal = pkgFilter.value;
  pkgFilter.innerHTML = `<option value="all">Tüm Paketler</option>` +
    db.Paketler.map(p => `<option value="${p.PaketID}">${escapeHtml(p.PaketAdi)}</option>`).join("");
  pkgFilter.value = currentVal || "all";
  renderMembersList();
}

function getFilteredMembers() {
  const q = document.getElementById("member-search").value.trim().toLowerCase();
  const statusF = document.getElementById("member-status-filter").value;
  const pkgF = document.getElementById("member-package-filter").value;

  return db.Uyeler.filter(u => {
    const st = computeMemberState(u);
    const matchText = !q ||
      u.AdSoyad.toLowerCase().includes(q) ||
      u.Telefon.toLowerCase().includes(q) ||
      (u.Eposta || "").toLowerCase().includes(q);
    const matchStatus = statusF === "all" || st.label === statusF;
    const matchPkg = pkgF === "all" || String(u.PaketID) === pkgF;
    return matchText && matchStatus && matchPkg;
  }).sort((a, b) => b.UyeID - a.UyeID);
}

function renderMembersList() {
  const list = getFilteredMembers();
  const tbody = document.getElementById("members-table-body");
  const mobileList = document.getElementById("members-mobile-cards");
  const emptyEl = document.getElementById("members-empty-state");

  if (!list.length) {
    tbody.innerHTML = "";
    mobileList.innerHTML = "";
    emptyEl.classList.remove("hidden");
    return;
  }
  emptyEl.classList.add("hidden");

  tbody.innerHTML = list.map(u => {
    const pkg = getPackageById(u.PaketID);
    const st = computeMemberState(u);
    const daysText = st.daysLeft < 0 ? `${st.daysLeft} gün` : `${st.daysLeft} gün`;
    return `
      <tr>
        <td>
          <div class="cell-primary">${escapeHtml(u.AdSoyad)}</div>
          <div class="cell-sub">${escapeHtml(u.Eposta)}</div>
        </td>
        <td>${escapeHtml(u.Telefon)}</td>
        <td>${escapeHtml(pkg ? pkg.PaketAdi : "-")}</td>
        <td>${formatDateTR(u.BitisTarihi)}</td>
        <td><strong>${daysText}</strong></td>
        <td><span class="badge ${st.cls}">${st.label}</span></td>
        <td>
          <div class="action-group">
            <button type="button" class="btn btn-outline btn-xs" onclick="openMemberDetail(${u.UyeID})">Detay</button>
            <button type="button" class="btn btn-outline btn-xs" onclick="openMemberModal(${u.UyeID})">Düzenle</button>
            <button type="button" class="btn btn-danger-soft btn-xs" onclick="deleteMember(${u.UyeID})">Sil</button>
          </div>
        </td>
      </tr>
    `;
  }).join("");

  mobileList.innerHTML = list.map(u => {
    const pkg = getPackageById(u.PaketID);
    const st = computeMemberState(u);
    return `
      <div class="mobile-data-card">
        <div class="mobile-card-top">
          <div>
            <strong>${escapeHtml(u.AdSoyad)}</strong>
            <div class="cell-sub">${escapeHtml(u.Eposta)}</div>
          </div>
          <span class="badge ${st.cls}">${st.label}</span>
        </div>
        <div class="mobile-card-grid">
          <span><strong>Paket</strong>${escapeHtml(pkg ? pkg.PaketAdi : "-")}</span>
          <span><strong>Kalan Gün</strong>${st.daysLeft} gün</span>
          <span><strong>Bitiş</strong>${formatDateTR(u.BitisTarihi)}</span>
          <span><strong>Telefon</strong>${escapeHtml(u.Telefon)}</span>
        </div>
        <div class="action-group">
          <button type="button" class="btn btn-outline btn-xs" onclick="openMemberDetail(${u.UyeID})">Detay</button>
          <button type="button" class="btn btn-outline btn-xs" onclick="openMemberModal(${u.UyeID})">Düzenle</button>
          <button type="button" class="btn btn-danger-soft btn-xs" onclick="deleteMember(${u.UyeID})">Sil</button>
        </div>
      </div>
    `;
  }).join("");
}

["member-search", "member-status-filter", "member-package-filter"].forEach(id => {
  document.getElementById(id).addEventListener("input", renderMembersList);
  document.getElementById(id).addEventListener("change", renderMembersList);
});
document.getElementById("add-member-btn").addEventListener("click", () => openMemberModal());

function openMemberModal(editId = null) {
  const member = editId ? getMemberById(editId) : null;
  if (!db.Paketler.length) {
    toast("Önce en az bir üyelik paketi tanımlayınız.", "warning");
    return;
  }
  const pkgOptions = db.Paketler.map(p =>
    `<option value="${p.PaketID}" ${member && Number(member.PaketID) === Number(p.PaketID) ? "selected" : ""}>${escapeHtml(p.PaketAdi)} (${p.SureGun} gün • ${formatCurrency(p.Ucret)})</option>`
  ).join("");

  const startVal = member ? member.BaslangicTarihi : todayISO();
  const initialPkg = member ? getPackageById(member.PaketID) : db.Paketler[0];
  const endVal = member ? member.BitisTarihi : addDaysISO(startVal, initialPkg.SureGun);

  openModal(member ? "Üye Bilgilerini Düzenle" : "Yeni Üye Ekle", `
    <div id="m-form-alert" class="alert error hidden"></div>
    <form id="member-crud-form" novalidate>
      <div class="form-group">
        <label for="mf-name">Ad Soyad</label>
        <input type="text" id="mf-name" value="${escapeHtml(member ? member.AdSoyad : "")}" placeholder="Örn: Mert Özkan" required />
      </div>
      <div class="form-row">
        <div class="form-group">
          <label for="mf-phone">Telefon</label>
          <input type="tel" id="mf-phone" value="${escapeHtml(member ? member.Telefon : "")}" placeholder="05xx xxx xx xx" required />
        </div>
        <div class="form-group">
          <label for="mf-email">E-posta</label>
          <input type="email" id="mf-email" value="${escapeHtml(member ? member.Eposta : "")}" placeholder="uye@ornek.com" required />
        </div>
      </div>
      <div class="form-row">
        <div class="form-group">
          <label for="mf-package">Üyelik Paketi</label>
          <select id="mf-package">${pkgOptions}</select>
        </div>
        <div class="form-group">
          <label for="mf-status">Üyelik Durumu</label>
          <select id="mf-status">
            <option value="Aktif" ${!member || member.Durum === "Aktif" ? "selected" : ""}>Aktif (Süreye Göre)</option>
            <option value="Donduruldu" ${member && member.Durum === "Donduruldu" ? "selected" : ""}>Donduruldu</option>
          </select>
        </div>
      </div>
      <div class="form-row">
        <div class="form-group">
          <label for="mf-start">Başlangıç Tarihi</label>
          <input type="date" id="mf-start" value="${startVal}" required />
        </div>
        <div class="form-group">
          <label for="mf-end">Bitiş Tarihi (Otomatik)</label>
          <input type="date" id="mf-end" value="${endVal}" required />
        </div>
      </div>
      ${member ? `
      <div class="form-group">
        <label for="mf-password">Yeni Parola (İsteğe Bağlı)</label>
        <input type="password" id="mf-password" placeholder="Değiştirmek istemiyorsanız boş bırakın" />
      </div>` : `
      <div class="form-group">
        <label for="mf-password">Üye Giriş Parolası</label>
        <input type="password" id="mf-password" placeholder="En az 6 karakter" required />
      </div>
      <label class="checkbox-row">
        <input type="checkbox" id="mf-create-payment" checked />
        <span>İlk paket ödemesini otomatik olarak Ödemeler tablosuna ekle</span>
      </label>
      <div class="form-group" id="mf-pay-type-wrap">
        <label for="mf-pay-type">Ödeme Türü</label>
        <select id="mf-pay-type">
          <option value="Nakit">Nakit</option>
          <option value="Kredi Kartı">Kredi Kartı</option>
          <option value="Havale/EFT">Havale/EFT</option>
        </select>
      </div>`}
      <div class="modal-actions">
        <button type="button" class="btn btn-outline" id="mf-cancel">İptal</button>
        <button type="submit" class="btn btn-primary">${member ? "Güncelle" : "Üyeyi Kaydet"}</button>
      </div>
    </form>
  `, (body) => {
    const alertEl = body.querySelector("#m-form-alert");
    const pkgSel = body.querySelector("#mf-package");
    const startInput = body.querySelector("#mf-start");
    const endInput = body.querySelector("#mf-end");
    const recalcEnd = () => {
      const p = getPackageById(pkgSel.value);
      if (p && startInput.value) endInput.value = addDaysISO(startInput.value, p.SureGun);
    };
    pkgSel.addEventListener("change", recalcEnd);
    startInput.addEventListener("change", recalcEnd);

    const createPayChk = body.querySelector("#mf-create-payment");
    if (createPayChk) {
      createPayChk.addEventListener("change", () => {
        body.querySelector("#mf-pay-type-wrap").classList.toggle("hidden", !createPayChk.checked);
      });
    }

    body.querySelector("#mf-cancel").addEventListener("click", closeModal);
    body.querySelector("#member-crud-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      alertEl.classList.add("hidden");
      const name = body.querySelector("#mf-name").value.trim();
      const phone = body.querySelector("#mf-phone").value.trim();
      const email = body.querySelector("#mf-email").value.trim().toLowerCase();
      const pkgId = Number(pkgSel.value);
      const status = body.querySelector("#mf-status").value;
      const start = startInput.value;
      const end = endInput.value;
      const pw = body.querySelector("#mf-password").value;

      if (!name || !phone || !email || !start || !end) {
        alertEl.textContent = "Lütfen zorunlu alanların tamamını doldurunuz.";
        alertEl.classList.remove("hidden");
        return;
      }
      if (!isValidPhone(phone)) {
        alertEl.textContent = "Geçerli bir telefon numarası giriniz.";
        alertEl.classList.remove("hidden");
        return;
      }
      if (!isValidEmail(email)) {
        alertEl.textContent = "Geçerli bir e-posta adresi giriniz.";
        alertEl.classList.remove("hidden");
        return;
      }
      if (end < start) {
        alertEl.textContent = "Bitiş tarihi başlangıç tarihinden önce olamaz.";
        alertEl.classList.remove("hidden");
        return;
      }
      const duplicate = db.Uyeler.find(u =>
        (u.Eposta || "").toLowerCase() === email && (!member || u.UyeID !== member.UyeID)
      );
      if (duplicate || email === db.meta.adminEmail.toLowerCase()) {
        alertEl.textContent = "Bu e-posta adresi başka bir hesapta kullanılıyor.";
        alertEl.classList.remove("hidden");
        return;
      }
      if (!member && pw.length < 6) {
        alertEl.textContent = "Yeni üye parolası en az 6 karakter olmalıdır.";
        alertEl.classList.remove("hidden");
        return;
      }
      if (member && pw && pw.length < 6) {
        alertEl.textContent = "Yeni parola en az 6 karakter olmalıdır.";
        alertEl.classList.remove("hidden");
        return;
      }

      if (member) {
        member.AdSoyad = name;
        member.Telefon = phone;
        member.Eposta = email;
        member.PaketID = pkgId;
        member.Durum = status;
        member.BaslangicTarihi = start;
        member.BitisTarihi = end;
        if (pw) member.SifreHash = await sha256Hex(pw);
        saveDB();
        toast("Üye bilgileri güncellendi.");
      } else {
        const newId = nextId(db.Uyeler, "UyeID");
        const pwHash = await sha256Hex(pw);
        db.Uyeler.push({
          UyeID: newId,
          AdSoyad: name,
          Telefon: phone,
          Eposta: email,
          SifreHash: pwHash,
          PaketID: pkgId,
          BaslangicTarihi: start,
          BitisTarihi: end,
          Durum: status
        });
        if (createPayChk && createPayChk.checked) {
          const pkg = getPackageById(pkgId);
          db.Odemeler.push({
            OdemeID: nextId(db.Odemeler, "OdemeID"),
            UyeID: newId,
            Tutar: pkg ? pkg.Ucret : 0,
            OdemeTarihi: start,
            OdemeTuru: body.querySelector("#mf-pay-type").value,
            Aciklama: `Yeni kayıt — ${pkg ? pkg.PaketAdi : ""}`
          });
        }
        saveDB();
        toast("Yeni üye başarıyla eklendi.");
      }

      closeModal();
      switchAdminPage(currentAdminPage);
    });
  });
}

function openMemberDetail(id) {
  const u = getMemberById(id);
  if (!u) return;
  const pkg = getPackageById(u.PaketID);
  const st = computeMemberState(u);
  const payments = db.Odemeler.filter(o => Number(o.UyeID) === Number(id)).sort((a, b) => b.OdemeID - a.OdemeID);
  const programs = db.Programlar.filter(p => Number(p.UyeID) === Number(id));

  openModal(`${u.AdSoyad} — Üye Detayı`, `
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.85rem;flex-wrap:wrap;gap:0.5rem;">
      <div>
        <div class="cell-sub">${escapeHtml(u.Eposta)} • ${escapeHtml(u.Telefon)}</div>
      </div>
      <span class="badge ${st.cls}">${st.label} (${st.daysLeft} gün)</span>
    </div>
    <div class="details-grid" style="margin-bottom:1rem;">
      <div class="detail-item"><span>Paket</span><strong>${escapeHtml(pkg ? pkg.PaketAdi : "-")}</strong></div>
      <div class="detail-item"><span>Başlangıç</span><strong>${formatDateTR(u.BaslangicTarihi)}</strong></div>
      <div class="detail-item"><span>Bitiş</span><strong>${formatDateTR(u.BitisTarihi)}</strong></div>
    </div>
    <h4 style="margin-bottom:0.45rem;">Ödemeler (${payments.length})</h4>
    <div class="list-stack" style="margin-bottom:1rem;">
      ${payments.length ? payments.map(o => `
        <div class="list-row">
          <span><strong>${formatCurrency(o.Tutar)}</strong> • ${escapeHtml(o.OdemeTuru)}</span>
          <span class="cell-sub">${formatDateTR(o.OdemeTarihi)}</span>
        </div>
      `).join("") : `<div class="muted small">Kayıtlı ödeme yok.</div>`}
    </div>
    <h4 style="margin-bottom:0.45rem;">Atanmış Hareketler (${programs.length})</h4>
    <div class="list-stack" style="margin-bottom:1rem;">
      ${programs.length ? programs.map(p => `
        <div class="list-row">
          <span><strong>${escapeHtml(p.Gun)}:</strong> ${escapeHtml(p.HareketAdi)}</span>
          <span class="cell-sub">${p.SetSayisi} set × ${escapeHtml(p.TekrarSayisi)}</span>
        </div>
      `).join("") : `<div class="muted small">Atanmış antrenman programı bulunmuyor.</div>`}
    </div>
    <div class="modal-actions">
      <button type="button" class="btn btn-outline btn-sm" id="det-prog-btn">Programı Düzenle</button>
      <button type="button" class="btn btn-primary btn-sm" id="det-pay-btn">+ Ödeme Al</button>
    </div>
  `, (body) => {
    body.querySelector("#det-pay-btn").addEventListener("click", () => { closeModal(); openPaymentModal(null, u.UyeID); });
    body.querySelector("#det-prog-btn").addEventListener("click", () => {
      closeModal();
      switchAdminPage("programs");
      const sel = document.getElementById("program-member-select");
      sel.value = String(u.UyeID);
      renderAdminProgramGrid();
    });
  });
}

function deleteMember(id) {
  const u = getMemberById(id);
  if (!u) return;
  confirmAction(
    "Üyeyi Sil",
    `${u.AdSoyad} adlı üyeyi ve bu üyeye bağlı ödeme/program kayıtlarını silmek istediğinize emin misiniz?`,
    "Evet, Sil",
    () => {
      db.Uyeler = db.Uyeler.filter(x => x.UyeID !== id);
      db.Odemeler = db.Odemeler.filter(x => x.UyeID !== id);
      db.Programlar = db.Programlar.filter(x => x.UyeID !== id);
      saveDB();
      toast("Üye kaydı silindi.");
      switchAdminPage(currentAdminPage);
    }
  );
}

document.getElementById("export-members-csv-btn").addEventListener("click", () => {
  const rows = getFilteredMembers();
  if (!rows.length) {
    toast("Dışa aktarılacak üye bulunmuyor.", "warning");
    return;
  }
  const header = ["UyeID", "AdSoyad", "Eposta", "Telefon", "Paket", "BaslangicTarihi", "BitisTarihi", "KalanGun", "Durum"];
  const csvLines = [header.join(";")];
  rows.forEach(u => {
    const pkg = getPackageById(u.PaketID);
    const st = computeMemberState(u);
    csvLines.push([
      u.UyeID,
      `"${u.AdSoyad.replace(/"/g, '""')}"`,
      u.Eposta,
      `"${u.Telefon}"`,
      `"${(pkg ? pkg.PaketAdi : "-").replace(/"/g, '""')}"`,
      u.BaslangicTarihi,
      u.BitisTarihi,
      st.daysLeft,
      st.label
    ].join(";"));
  });
  const blob = new Blob(["\uFEFF" + csvLines.join("\n")], { type: "text/csv;charset=utf-8;" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `fittakip-uyeler-${todayISO()}.csv`;
  a.click();
  URL.revokeObjectURL(url);
  toast("Üye listesi CSV olarak indirildi.");
});

/* ---------- 3. PAKETLER (CRUD) ---------- */
document.getElementById("add-package-btn").addEventListener("click", () => openPackageModal());

function renderPackagesPage() {
  const grid = document.getElementById("packages-grid");
  if (!db.Paketler.length) {
    grid.innerHTML = `<div class="card empty-state">Henüz tanımlanmış paket bulunmuyor.</div>`;
    return;
  }
  grid.innerHTML = db.Paketler.map(p => {
    const count = db.Uyeler.filter(u => Number(u.PaketID) === Number(p.PaketID)).length;
    return `
      <div class="package-card">
        <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:0.5rem;">
          <h3>${escapeHtml(p.PaketAdi)}</h3>
          <span class="badge aktif">${p.SureGun} Gün</span>
        </div>
        <div class="package-price">${formatCurrency(p.Ucret)}</div>
        <p class="package-meta">${escapeHtml(p.Aciklama || "Standart salon üyelik paketi")}</p>
        <p class="cell-sub">Kayıtlı üye sayısı: <strong>${count}</strong></p>
        <div class="action-group" style="margin-top:auto;">
          <button type="button" class="btn btn-outline btn-xs" onclick="openPackageModal(${p.PaketID})">Düzenle</button>
          <button type="button" class="btn btn-danger-soft btn-xs" onclick="deletePackage(${p.PaketID})">Sil</button>
        </div>
      </div>
    `;
  }).join("");
}

function openPackageModal(editId = null) {
  const pkg = editId ? getPackageById(editId) : null;
  openModal(pkg ? "Paketi Düzenle" : "Yeni Paket Ekle", `
    <div id="pkg-form-alert" class="alert error hidden"></div>
    <form id="pkg-form" novalidate>
      <div class="form-group">
        <label for="pf-name">Paket Adı</label>
        <input type="text" id="pf-name" value="${escapeHtml(pkg ? pkg.PaketAdi : "")}" placeholder="Örn: Öğrenci 1 Aylık" required />
      </div>
      <div class="form-row">
        <div class="form-group">
          <label for="pf-days">Süre (Gün)</label>
          <input type="number" id="pf-days" min="1" max="1095" value="${pkg ? pkg.SureGun : 30}" required />
        </div>
        <div class="form-group">
          <label for="pf-price">Ücret (₺)</label>
          <input type="number" id="pf-price" min="0" step="10" value="${pkg ? pkg.Ucret : 1200}" required />
        </div>
      </div>
      <div class="form-group">
        <label for="pf-desc">Açıklama</label>
        <textarea id="pf-desc" rows="2" placeholder="Paket kapsamı...">${escapeHtml(pkg ? pkg.Aciklama || "" : "")}</textarea>
      </div>
      <div class="modal-actions">
        <button type="button" class="btn btn-outline" id="pf-cancel">İptal</button>
        <button type="submit" class="btn btn-primary">${pkg ? "Güncelle" : "Paketi Ekle"}</button>
      </div>
    </form>
  `, (body) => {
    body.querySelector("#pf-cancel").addEventListener("click", closeModal);
    body.querySelector("#pkg-form").addEventListener("submit", (e) => {
      e.preventDefault();
      const alertEl = body.querySelector("#pkg-form-alert");
      const name = body.querySelector("#pf-name").value.trim();
      const days = Number(body.querySelector("#pf-days").value);
      const price = Number(body.querySelector("#pf-price").value);
      const desc = body.querySelector("#pf-desc").value.trim();
      if (!name || days < 1 || price < 0) {
        alertEl.textContent = "Geçerli paket adı, süre (en az 1 gün) ve ücret giriniz.";
        alertEl.classList.remove("hidden");
        return;
      }
      if (pkg) {
        pkg.PaketAdi = name;
        pkg.SureGun = days;
        pkg.Ucret = price;
        pkg.Aciklama = desc;
        toast("Paket güncellendi.");
      } else {
        db.Paketler.push({ PaketID: nextId(db.Paketler, "PaketID"), PaketAdi: name, SureGun: days, Ucret: price, Aciklama: desc });
        toast("Yeni paket eklendi.");
      }
      saveDB();
      closeModal();
      renderPackagesPage();
    });
  });
}

function deletePackage(id) {
  const usedCount = db.Uyeler.filter(u => Number(u.PaketID) === Number(id)).length;
  if (usedCount > 0) {
    toast(`Bu paket ${usedCount} üyede tanımlı olduğu için silinemez. Önce üyelerin paketini değiştiriniz.`, "error");
    return;
  }
  const pkg = getPackageById(id);
  if (!pkg) return;
  confirmAction("Paketi Sil", `"${pkg.PaketAdi}" paketini silmek istediğinize emin misiniz?`, "Evet, Sil", () => {
    db.Paketler = db.Paketler.filter(p => p.PaketID !== id);
    saveDB();
    toast("Paket silindi.");
    renderPackagesPage();
  });
}

/* ---------- 4. ÖDEMELER (CRUD + OTOMATİK SÜRE UZATMA) ---------- */
["payment-search", "payment-type-filter"].forEach(id => {
  document.getElementById(id).addEventListener("input", renderPaymentsPage);
  document.getElementById(id).addEventListener("change", renderPaymentsPage);
});
document.getElementById("add-payment-btn").addEventListener("click", () => openPaymentModal());

function renderPaymentsPage() {
  const q = document.getElementById("payment-search").value.trim().toLowerCase();
  const typeF = document.getElementById("payment-type-filter").value;

  const list = db.Odemeler.filter(o => {
    const u = getMemberById(o.UyeID);
    const uName = u ? u.AdSoyad.toLowerCase() : "";
    const matchText = !q || uName.includes(q) || (o.Aciklama || "").toLowerCase().includes(q);
    const matchType = typeF === "all" || o.OdemeTuru === typeF;
    return matchText && matchType;
  }).sort((a, b) => b.OdemeID - a.OdemeID);

  const total = list.reduce((s, o) => s + Number(o.Tutar || 0), 0);
  document.getElementById("payments-filtered-total").textContent = `Toplam: ${formatCurrency(total)}`;

  const tbody = document.getElementById("payments-table-body");
  const mobileList = document.getElementById("payments-mobile-cards");
  const emptyEl = document.getElementById("payments-empty-state");

  if (!list.length) {
    tbody.innerHTML = "";
    mobileList.innerHTML = "";
    emptyEl.classList.remove("hidden");
    return;
  }
  emptyEl.classList.add("hidden");

  tbody.innerHTML = list.map(o => {
    const u = getMemberById(o.UyeID);
    return `
      <tr>
        <td>#${o.OdemeID}</td>
        <td class="cell-primary">${escapeHtml(u ? u.AdSoyad : "Silinen Üye")}</td>
        <td><strong>${formatCurrency(o.Tutar)}</strong></td>
        <td>${formatDateTR(o.OdemeTarihi)}</td>
        <td><span class="badge aktif">${escapeHtml(o.OdemeTuru)}</span></td>
        <td>${escapeHtml(o.Aciklama || "-")}</td>
        <td>
          <div class="action-group">
            <button type="button" class="btn btn-outline btn-xs" onclick="openPaymentModal(${o.OdemeID})">Düzenle</button>
            <button type="button" class="btn btn-danger-soft btn-xs" onclick="deletePayment(${o.OdemeID})">Sil</button>
          </div>
        </td>
      </tr>
    `;
  }).join("");

  mobileList.innerHTML = list.map(o => {
    const u = getMemberById(o.UyeID);
    return `
      <div class="mobile-data-card">
        <div class="mobile-card-top">
          <strong>${escapeHtml(u ? u.AdSoyad : "Silinen Üye")}</strong>
          <strong>${formatCurrency(o.Tutar)}</strong>
        </div>
        <div class="mobile-card-grid">
          <span><strong>Tarih</strong>${formatDateTR(o.OdemeTarihi)}</span>
          <span><strong>Tür</strong>${escapeHtml(o.OdemeTuru)}</span>
        </div>
        <div class="cell-sub">${escapeHtml(o.Aciklama || "-")}</div>
        <div class="action-group">
          <button type="button" class="btn btn-outline btn-xs" onclick="openPaymentModal(${o.OdemeID})">Düzenle</button>
          <button type="button" class="btn btn-danger-soft btn-xs" onclick="deletePayment(${o.OdemeID})">Sil</button>
        </div>
      </div>
    `;
  }).join("");
}

function openPaymentModal(editId = null, preselectMemberId = null) {
  if (!db.Uyeler.length) {
    toast("Ödeme eklemek için önce üye kaydı oluşturunuz.", "warning");
    return;
  }
  const payment = editId ? db.Odemeler.find(o => o.OdemeID === editId) : null;
  const selMemberId = payment ? payment.UyeID : (preselectMemberId || db.Uyeler[0].UyeID);
  const selMember = getMemberById(selMemberId);
  const selPkg = selMember ? getPackageById(selMember.PaketID) : null;

  openModal(payment ? "Ödeme Kaydını Düzenle" : "Yeni Ödeme Kaydı", `
    <div id="pay-form-alert" class="alert error hidden"></div>
    <form id="pay-form" novalidate>
      <div class="form-group">
        <label for="pay-member">Üye</label>
        <select id="pay-member">
          ${db.Uyeler.map(u => `<option value="${u.UyeID}" ${Number(u.UyeID) === Number(selMemberId) ? "selected" : ""}>${escapeHtml(u.AdSoyad)}</option>`).join("")}
        </select>
      </div>
      <div class="form-row">
        <div class="form-group">
          <label for="pay-amount">Tutar (₺)</label>
          <input type="number" id="pay-amount" min="1" step="10" value="${payment ? payment.Tutar : (selPkg ? selPkg.Ucret : 1200)}" required />
        </div>
        <div class="form-group">
          <label for="pay-date">Ödeme Tarihi</label>
          <input type="date" id="pay-date" value="${payment ? payment.OdemeTarihi : todayISO()}" required />
        </div>
      </div>
      <div class="form-group">
        <label for="pay-type">Ödeme Türü</label>
        <select id="pay-type">
          <option value="Kredi Kartı" ${payment && payment.OdemeTuru === "Kredi Kartı" ? "selected" : ""}>Kredi Kartı</option>
          <option value="Nakit" ${payment && payment.OdemeTuru === "Nakit" ? "selected" : ""}>Nakit</option>
          <option value="Havale/EFT" ${payment && payment.OdemeTuru === "Havale/EFT" ? "selected" : ""}>Havale/EFT</option>
        </select>
      </div>
      <div class="form-group">
        <label for="pay-desc">Açıklama</label>
        <input type="text" id="pay-desc" value="${escapeHtml(payment ? payment.Aciklama || "" : (selPkg ? selPkg.PaketAdi + " yenileme" : ""))}" placeholder="Ödeme açıklaması" />
      </div>
      ${payment ? "" : `
      <label class="checkbox-row">
        <input type="checkbox" id="pay-extend" checked />
        <span>Üyenin bitiş tarihini mevcut paket süresi kadar otomatik uzat</span>
      </label>`}
      <div class="modal-actions">
        <button type="button" class="btn btn-outline" id="pay-cancel">İptal</button>
        <button type="submit" class="btn btn-primary">${payment ? "Güncelle" : "Ödemeyi Kaydet"}</button>
      </div>
    </form>
  `, (body) => {
    const mSel = body.querySelector("#pay-member");
    const amtInput = body.querySelector("#pay-amount");
    const descInput = body.querySelector("#pay-desc");
    if (!payment) {
      mSel.addEventListener("change", () => {
        const m = getMemberById(mSel.value);
        const p = m ? getPackageById(m.PaketID) : null;
        if (p) {
          amtInput.value = p.Ucret;
          descInput.value = `${p.PaketAdi} yenileme`;
        }
      });
    }
    body.querySelector("#pay-cancel").addEventListener("click", closeModal);
    body.querySelector("#pay-form").addEventListener("submit", (e) => {
      e.preventDefault();
      const alertEl = body.querySelector("#pay-form-alert");
      const mId = Number(mSel.value);
      const amount = Number(amtInput.value);
      const date = body.querySelector("#pay-date").value;
      const type = body.querySelector("#pay-type").value;
      const desc = descInput.value.trim();

      if (!amount || amount <= 0 || !date) {
        alertEl.textContent = "Geçerli bir tutar ve ödeme tarihi giriniz.";
        alertEl.classList.remove("hidden");
        return;
      }
      if (payment) {
        payment.UyeID = mId;
        payment.Tutar = amount;
        payment.OdemeTarihi = date;
        payment.OdemeTuru = type;
        payment.Aciklama = desc;
        toast("Ödeme kaydı güncellendi.");
      } else {
        db.Odemeler.push({ OdemeID: nextId(db.Odemeler, "OdemeID"), UyeID: mId, Tutar: amount, OdemeTarihi: date, OdemeTuru: type, Aciklama: desc });
        const extendChk = body.querySelector("#pay-extend");
        const member = getMemberById(mId);
        const pkg = member ? getPackageById(member.PaketID) : null;
        if (extendChk && extendChk.checked && member && pkg) {
          const base = member.BitisTarihi >= todayISO() ? member.BitisTarihi : todayISO();
          member.BitisTarihi = addDaysISO(base, pkg.SureGun);
          member.Durum = "Aktif";
          toast(`Ödeme kaydedildi ve üyelik ${pkg.SureGun} gün uzatıldı.`);
        } else {
          toast("Ödeme kaydı eklendi.");
        }
      }
      saveDB();
      closeModal();
      switchAdminPage(currentAdminPage);
    });
  });
}

function deletePayment(id) {
  confirmAction("Ödemeyi Sil", `#${id} numaralı ödeme kaydını silmek istediğinize emin misiniz?`, "Evet, Sil", () => {
    db.Odemeler = db.Odemeler.filter(o => o.OdemeID !== id);
    saveDB();
    toast("Ödeme kaydı silindi.");
    renderPaymentsPage();
  });
}

/* ---------- 5. ANTRENMAN PROGRAMI (CRUD) ---------- */
document.getElementById("program-member-select").addEventListener("change", renderAdminProgramGrid);
document.getElementById("add-program-btn").addEventListener("click", () => openProgramModal());
document.getElementById("seed-member-program-btn").addEventListener("click", () => {
  const mId = Number(document.getElementById("program-member-select").value);
  if (!mId) return;
  const existing = db.Programlar.filter(p => Number(p.UyeID) === mId);
  if (existing.length > 0) {
    toast("Bu üyede zaten hareket kayıtları var. İsterseniz manuel ekleyebilirsiniz.", "warning");
    return;
  }
  assignStarterProgram(mId);
  saveDB();
  toast("Hazır başlangıç programı üyeye atandı.");
  renderAdminProgramGrid();
});

function assignStarterProgram(memberId) {
  const starter = [
    ["Pazartesi", "Chest Press Makinesi", 3, "12"],
    ["Pazartesi", "Lat Pulldown", 3, "12"],
    ["Pazartesi", "Plank", 3, "30 sn"],
    ["Çarşamba", "Leg Press", 3, "12"],
    ["Çarşamba", "Dumbbell Shoulder Press", 3, "10-12"],
    ["Cuma", "Kürek (Rowing) Makinesi", 1, "15 dk"],
    ["Cuma", "Dumbbell Biceps Curl", 3, "12"]
  ];
  starter.forEach(([gun, hareket, set, tekrar]) => {
    db.Programlar.push({
      ProgramID: nextId(db.Programlar, "ProgramID"),
      UyeID: memberId,
      Gun: gun,
      HareketAdi: hareket,
      SetSayisi: set,
      TekrarSayisi: tekrar
    });
  });
}

function renderProgramsPage() {
  const sel = document.getElementById("program-member-select");
  const prev = sel.value;
  if (!db.Uyeler.length) {
    sel.innerHTML = `<option value="">Üye yok</option>`;
    document.getElementById("admin-program-grid").innerHTML = `<div class="card empty-state">Program atamak için önce üye ekleyin.</div>`;
    return;
  }
  sel.innerHTML = db.Uyeler.map(u => `<option value="${u.UyeID}">${escapeHtml(u.AdSoyad)}</option>`).join("");
  if (prev && db.Uyeler.some(u => String(u.UyeID) === prev)) sel.value = prev;
  renderAdminProgramGrid();
}

function renderAdminProgramGrid() {
  const mId = Number(document.getElementById("program-member-select").value);
  const grid = document.getElementById("admin-program-grid");
  if (!mId) {
    grid.innerHTML = "";
    return;
  }
  const items = db.Programlar.filter(p => Number(p.UyeID) === mId);
  grid.innerHTML = DAYS_OF_WEEK.map(day => {
    const dayItems = items.filter(p => p.Gun === day);
    return `
      <div class="day-card">
        <div class="day-card-header">
          <h4>${day}</h4>
          <button type="button" class="btn btn-ghost btn-xs" onclick="openProgramModal(null, '${day}')">+ Ekle</button>
        </div>
        ${dayItems.length ? dayItems.map(p => `
          <div class="exercise-item">
            <div>
              <div class="exercise-title">${escapeHtml(p.HareketAdi)}</div>
              <div class="exercise-meta">${p.SetSayisi} set × ${escapeHtml(p.TekrarSayisi)}</div>
            </div>
            <div class="action-group">
              <button type="button" class="btn btn-outline btn-xs" onclick="openProgramModal(${p.ProgramID})" title="Düzenle">✎</button>
              <button type="button" class="btn btn-danger-soft btn-xs" onclick="deleteProgramItem(${p.ProgramID})" title="Sil">✕</button>
            </div>
          </div>
        `).join("") : `<div class="rest-day-note">Dinlenme günü / hareket atanmadı</div>`}
      </div>
    `;
  }).join("");
}

function openProgramModal(editId = null, preDay = "Pazartesi") {
  const mId = Number(document.getElementById("program-member-select").value);
  if (!mId) { toast("Önce üye seçiniz.", "warning"); return; }
  const item = editId ? db.Programlar.find(p => p.ProgramID === editId) : null;
  const selDay = item ? item.Gun : preDay;

  openModal(item ? "Hareketi Düzenle" : "Antrenman Hareketi Ekle", `
    <div id="prog-form-alert" class="alert error hidden"></div>
    <form id="prog-form" novalidate>
      <div class="form-group">
        <label for="pr-day">Gün</label>
        <select id="pr-day">${DAYS_OF_WEEK.map(d => `<option value="${d}" ${d === selDay ? "selected" : ""}>${d}</option>`).join("")}</select>
      </div>
      <div class="form-group">
        <label for="pr-name">Hareket Adı</label>
        <input type="text" id="pr-name" value="${escapeHtml(item ? item.HareketAdi : "")}" placeholder="Örn: Barbell Squat" required />
      </div>
      <div class="form-row">
        <div class="form-group">
          <label for="pr-sets">Set Sayısı</label>
          <input type="number" id="pr-sets" min="1" max="20" value="${item ? item.SetSayisi : 3}" required />
        </div>
        <div class="form-group">
          <label for="pr-reps">Tekrar / Süre</label>
          <input type="text" id="pr-reps" value="${escapeHtml(item ? item.TekrarSayisi : "12")}" placeholder="Örn: 10-12 veya 30 dk" required />
        </div>
      </div>
      <div class="modal-actions">
        <button type="button" class="btn btn-outline" id="pr-cancel">İptal</button>
        <button type="submit" class="btn btn-primary">${item ? "Güncelle" : "Hareketi Ekle"}</button>
      </div>
    </form>
  `, (body) => {
    body.querySelector("#pr-cancel").addEventListener("click", closeModal);
    body.querySelector("#prog-form").addEventListener("submit", (e) => {
      e.preventDefault();
      const alertEl = body.querySelector("#prog-form-alert");
      const gun = body.querySelector("#pr-day").value;
      const name = body.querySelector("#pr-name").value.trim();
      const sets = Number(body.querySelector("#pr-sets").value);
      const reps = body.querySelector("#pr-reps").value.trim();
      if (!name || sets < 1 || !reps) {
        alertEl.textContent = "Hareket adı, set ve tekrar alanlarını eksiksiz doldurunuz.";
        alertEl.classList.remove("hidden");
        return;
      }
      if (item) {
        item.Gun = gun;
        item.HareketAdi = name;
        item.SetSayisi = sets;
        item.TekrarSayisi = reps;
        toast("Hareket güncellendi.");
      } else {
        db.Programlar.push({ ProgramID: nextId(db.Programlar, "ProgramID"), UyeID: mId, Gun: gun, HareketAdi: name, SetSayisi: sets, TekrarSayisi: reps });
        toast("Hareket programa eklendi.");
      }
      saveDB();
      closeModal();
      renderAdminProgramGrid();
    });
  });
}

function deleteProgramItem(id) {
  confirmAction("Hareketi Sil", "Bu egzersizi üyenin programından kaldırmak istiyor musunuz?", "Kaldır", () => {
    db.Programlar = db.Programlar.filter(p => p.ProgramID !== id);
    saveDB();
    toast("Hareket silindi.");
    renderAdminProgramGrid();
  });
}

/* ---------- 6. RAPORLAR VE AYARLAR ---------- */
function renderReportsPage() {
  const states = db.Uyeler.map(computeMemberState);
  const totalPay = db.Odemeler.reduce((s, o) => s + Number(o.Tutar || 0), 0);
  const avgPay = db.Odemeler.length ? totalPay / db.Odemeler.length : 0;
  document.getElementById("report-summary-content").innerHTML = `
    <div class="report-row"><span>Rapor Tarihi</span><strong>${formatDateTR(todayISO())}</strong></div>
    <div class="report-row"><span>Toplam Üye Sayısı</span><strong>${db.Uyeler.length}</strong></div>
    <div class="report-row"><span>Aktif + Yaklaşan Üye</span><strong>${states.filter(s => s.label === "Aktif" || s.label === "Yaklaşıyor").length}</strong></div>
    <div class="report-row"><span>Süresi Dolan Üye</span><strong>${states.filter(s => s.label === "Süresi Doldu").length}</strong></div>
    <div class="report-row"><span>Dondurulmuş Üye</span><strong>${states.filter(s => s.label === "Donduruldu").length}</strong></div>
    <div class="report-row"><span>Tanımlı Paket Sayısı</span><strong>${db.Paketler.length}</strong></div>
    <div class="report-row"><span>Toplam Antrenman Kaydı</span><strong>${db.Programlar.length}</strong></div>
    <div class="report-row"><span>Toplam Ödeme Tutarı</span><strong>${formatCurrency(totalPay)}</strong></div>
    <div class="report-row"><span>Ortalama Ödeme</span><strong>${formatCurrency(avgPay)}</strong></div>
  `;
}

document.getElementById("print-report-btn").addEventListener("click", () => window.print());

document.getElementById("admin-password-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const oldPw = document.getElementById("adm-old-pw").value;
  const newPw = document.getElementById("adm-new-pw").value;
  const newPw2 = document.getElementById("adm-new-pw2").value;
  if (!oldPw || !newPw || !newPw2) { toast("Tüm parola alanlarını doldurunuz.", "error"); return; }
  if ((await sha256Hex(oldPw)) !== db.meta.adminPasswordHash) { toast("Mevcut parola hatalı.", "error"); return; }
  if (newPw.length < 6) { toast("Yeni parola en az 6 karakter olmalıdır.", "error"); return; }
  if (newPw !== newPw2) { toast("Yeni parolalar eşleşmiyor.", "error"); return; }
  db.meta.adminPasswordHash = await sha256Hex(newPw);
  saveDB();
  e.target.reset();
  toast("Yönetici parolası başarıyla güncellendi.");
});

document.getElementById("export-backup-json-btn").addEventListener("click", () => {
  const blob = new Blob([JSON.stringify(db, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `fittakip-yedek-${todayISO()}.json`;
  a.click();
  URL.revokeObjectURL(url);
  toast("JSON yedeği indirildi.");
});

document.getElementById("reset-demo-data-btn").addEventListener("click", () => {
  confirmAction(
    "Örnek Verilere Sıfırla",
    "Mevcut tüm değişiklikler silinecek ve varsayılan örnek kayıtlar yüklenecektir. Devam etmek istiyor musunuz?",
    "Sıfırla",
    () => {
      db = createSeedDB();
      saveDB();
      toast("Varsayılan örnek veriler yüklendi.");
      switchAdminPage("dashboard");
    }
  );
});

/* ---------- ÜYE PANELİ ---------- */
document.querySelectorAll(".member-tab").forEach(tab => {
  tab.addEventListener("click", () => {
    currentMemberTab = tab.dataset.memberTab;
    const member = getMemberById(session.memberId);
    if (member) renderMemberView(member);
  });
});
document.getElementById("member-goto-program-btn").addEventListener("click", () => {
  currentMemberTab = "program";
  const member = getMemberById(session.memberId);
  if (member) renderMemberView(member);
});
document.getElementById("member-day-filter").addEventListener("change", () => {
  const member = getMemberById(session.memberId);
  if (member) renderMemberProgram(member);
});

function renderMemberView(member) {
  const pkg = getPackageById(member.PaketID);
  const st = computeMemberState(member);

  document.getElementById("member-hero-name").textContent = member.AdSoyad;
  const badge = document.getElementById("member-hero-status");
  badge.textContent = st.label;
  badge.className = `badge ${st.cls}`;
  document.getElementById("member-hero-package").textContent = pkg ? pkg.PaketAdi : "Paket Tanımlanmadı";
  document.getElementById("member-days-left").textContent = st.daysLeft < 0 ? "0" : String(st.daysLeft);

  document.querySelectorAll(".member-tab").forEach(t => {
    t.classList.toggle("active", t.dataset.memberTab === currentMemberTab);
  });
  document.querySelectorAll(".member-panel").forEach(p => {
    p.classList.toggle("hidden", p.id !== `member-tab-${currentMemberTab}`);
  });

  // Üyelik Özeti
  const totalDays = Math.max(1, Math.round((new Date(member.BitisTarihi) - new Date(member.BaslangicTarihi)) / 86400000));
  const usedDays = Math.min(totalDays, Math.max(0, totalDays - Math.max(0, st.daysLeft)));
  const pct = Math.min(100, Math.max(0, Math.round((usedDays / totalDays) * 100)));

  document.getElementById("member-progress-section").innerHTML = `
    <div style="display:flex;justify-content:space-between;font-size:0.86rem;font-weight:600;">
      <span>Geçen Süre: ${usedDays} / ${totalDays} gün</span>
      <span>${st.daysLeft < 0 ? "Üyelik süresi doldu" : `Kalan: ${st.daysLeft} gün`}</span>
    </div>
    <div class="progress-bar-track"><div class="progress-bar-fill" style="width:${pct}%"></div></div>
  `;
  document.getElementById("member-membership-details").innerHTML = `
    <div class="detail-item"><span>Paket Adı</span><strong>${escapeHtml(pkg ? pkg.PaketAdi : "-")}</strong></div>
    <div class="detail-item"><span>Başlangıç Tarihi</span><strong>${formatDateTR(member.BaslangicTarihi)}</strong></div>
    <div class="detail-item"><span>Bitiş Tarihi</span><strong>${formatDateTR(member.BitisTarihi)}</strong></div>
    <div class="detail-item"><span>Kayıtlı Telefon</span><strong>${escapeHtml(member.Telefon)}</strong></div>
  `;

  // Özet program önizlemesi (sadece hareket olan günler)
  const myPrograms = db.Programlar.filter(p => Number(p.UyeID) === Number(member.UyeID));
  const activeDays = DAYS_OF_WEEK.filter(d => myPrograms.some(p => p.Gun === d));
  const previewEl = document.getElementById("member-program-preview");
  previewEl.innerHTML = activeDays.length
    ? activeDays.slice(0, 3).map(d => {
        const list = myPrograms.filter(p => p.Gun === d);
        return `
          <div class="day-card">
            <div class="day-card-header"><h4>${d}</h4><span class="cell-sub">${list.length} hareket</span></div>
            ${list.map(p => `<div class="exercise-item"><div><div class="exercise-title">${escapeHtml(p.HareketAdi)}</div><div class="exercise-meta">${p.SetSayisi} set × ${escapeHtml(p.TekrarSayisi)}</div></div></div>`).join("")}
          </div>
        `;
      }).join("")
    : `<div class="empty-state">Henüz size atanmış bir antrenman programı bulunmuyor.</div>`;

  renderMemberProgram(member);
  renderMemberPayments(member);

  document.getElementById("mp-name").value = member.AdSoyad;
  document.getElementById("mp-email").value = member.Eposta;
  document.getElementById("mp-phone").value = member.Telefon;
}

function renderMemberProgram(member) {
  const filterDay = document.getElementById("member-day-filter").value;
  const myPrograms = db.Programlar.filter(p => Number(p.UyeID) === Number(member.UyeID));
  const days = filterDay === "all" ? DAYS_OF_WEEK : [filterDay];
  document.getElementById("member-program-grid").innerHTML = days.map(day => {
    const dayItems = myPrograms.filter(p => p.Gun === day);
    return `
      <div class="day-card">
        <div class="day-card-header"><h4>${day}</h4><span class="cell-sub">${dayItems.length} hareket</span></div>
        ${dayItems.length ? dayItems.map(p => `
          <div class="exercise-item">
            <div>
              <div class="exercise-title">${escapeHtml(p.HareketAdi)}</div>
              <div class="exercise-meta">${p.SetSayisi} set × ${escapeHtml(p.TekrarSayisi)}</div>
            </div>
          </div>
        `).join("") : `<div class="rest-day-note">Dinlenme günü</div>`}
      </div>
    `;
  }).join("");
}

function renderMemberPayments(member) {
  const payments = db.Odemeler.filter(o => Number(o.UyeID) === Number(member.UyeID)).sort((a, b) => b.OdemeID - a.OdemeID);
  const tbody = document.getElementById("member-payments-body");
  const mobile = document.getElementById("member-payments-mobile");
  const empty = document.getElementById("member-payments-empty");
  if (!payments.length) {
    tbody.innerHTML = "";
    mobile.innerHTML = "";
    empty.classList.remove("hidden");
    return;
  }
  empty.classList.add("hidden");
  tbody.innerHTML = payments.map(o => `
    <tr>
      <td>#${o.OdemeID}</td>
      <td><strong>${formatCurrency(o.Tutar)}</strong></td>
      <td>${formatDateTR(o.OdemeTarihi)}</td>
      <td><span class="badge aktif">${escapeHtml(o.OdemeTuru)}</span></td>
      <td>${escapeHtml(o.Aciklama || "-")}</td>
    </tr>
  `).join("");
  mobile.innerHTML = payments.map(o => `
    <div class="mobile-data-card">
      <div class="mobile-card-top"><strong>#${o.OdemeID} • ${escapeHtml(o.OdemeTuru)}</strong><strong>${formatCurrency(o.Tutar)}</strong></div>
      <div class="cell-sub">${formatDateTR(o.OdemeTarihi)} — ${escapeHtml(o.Aciklama || "-")}</div>
    </div>
  `).join("");
}

document.getElementById("member-profile-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const member = getMemberById(session.memberId);
  if (!member) return;
  const phone = document.getElementById("mp-phone").value.trim();
  if (!isValidPhone(phone)) {
    toast("Lütfen geçerli bir telefon numarası giriniz.", "error");
    return;
  }
  member.Telefon = phone;
  saveDB();
  toast("Telefon numaranız güncellendi.");
  renderMemberView(member);
});

document.getElementById("member-password-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const member = getMemberById(session.memberId);
  if (!member) return;
  const oldPw = document.getElementById("mp-old-pw").value;
  const newPw = document.getElementById("mp-new-pw").value;
  const newPw2 = document.getElementById("mp-new-pw2").value;
  if (!oldPw || !newPw || !newPw2) { toast("Tüm parola alanlarını doldurunuz.", "error"); return; }
  if ((await sha256Hex(oldPw)) !== member.SifreHash) { toast("Mevcut parola hatalı.", "error"); return; }
  if (newPw.length < 6) { toast("Yeni parola en az 6 karakter olmalıdır.", "error"); return; }
  if (newPw !== newPw2) { toast("Yeni parolalar eşleşmiyor.", "error"); return; }
  member.SifreHash = await sha256Hex(newPw);
  saveDB();
  e.target.reset();
  toast("Parolanız başarıyla değiştirildi.");
});

/* ---------- MODAL KAPATMA & BAŞLATMA ---------- */
document.getElementById("modal-close-btn").addEventListener("click", closeModal);
document.getElementById("modal-overlay").addEventListener("click", (e) => {
  if (e.target.id === "modal-overlay") closeModal();
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") closeModal();
});

routeApp();
