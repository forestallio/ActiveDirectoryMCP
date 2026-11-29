# ActiveDirectoryMCP — Mimari ve Geliştirme Planı

> Durum: **v0.8** (2026-11-29). v0.7'den farkı: owner ve SACL düzenleme kapsama alındı, güvenlik tanımlayıcısı yazımı `System.DirectoryServices` ile (§2 #4, #22, §6.4, §7.5); LAPS lab testi (§9). v0.7: Faz 5 kararı: ACL düzenleme, nesne oluşturma, okuma eklemeleri (§2 #22–24, §6.4, §7.5, §11). v0.6: Faz 4 kararı: GPO yönetimi + toplu rollback (§2 #20–21, §6.4, §7.4, §11). v0.5: Faz 3 tamamlandı (README kurulum kılavuzu, üretilen tool referansı `docs/tools.md`, §11, §12.3). v0.4: Faz 2 uygulandı; edit/rollback ayrıntıları uygulamaya göre güncellendi (§6.4, §6.6, §7.2, §11). v0.3: MCP karar vermeyen bir veri/edit katmanına indirildi (§2 #13–19); kapsam yalnızca MCP sunucusu + rollback; dağıtım yalnızca kaynak kod (§12).
> Proje adı: **ActiveDirectoryMCP** (2026-11-29). Teknik kısa önek `admcp` (ortam değişkenleri `ADMCP__*`, resource URI'leri `admcp://`).
> Lisans: **Apache-2.0**, açık kaynak. Versiyon kontrolü önce yerel git, sonra GitLab.

---

## 1. Amaç ve kapsam

On-prem Active Directory ile bir LLM istemcisi (Claude Desktop, Claude Code, VS Code, Cursor) üzerinden
doğal dilde etkileşime geçmeyi sağlayan, **adminin kendi makinesinde, kendi kimliğiyle çalışan** bir MCP sunucusu.

MCP **karar vermez**: istenen veriyi getirir veya istenen değişikliği yapar. Analiz, risk değerlendirmesi,
Tier-0 tanımı, güvenlik bulgusu tespiti ve düzeltme kararları kullanıcının kendi AI'ına ve kendisine aittir.
Yetkiyi yalnızca AD ACL'leri belirler.

| Alan (v1) | Örnek |
|---|---|
| **Arama / detay** | "Muhasebe OU'sundaki kilitli kullanıcılar kim?", "Bu kullanıcı hangi gruplara iç içe üye?", "Domain kökünün ACL'ini getir" |
| **Edit** | Kullanıcı/grup/OU oluşturma, attribute güncelleme, enable/disable/unlock, parola sıfırlama, grup üyeliği, taşıma, silme ve geri yükleme |
| **Rollback** | MCP'nin yaptığı bir değişikliği `changeId` ile geri almak |

### Kapsam dışı
Ürün **yalnızca MCP sunucusudur** (2026-11-29). Şunlar yoktur:
- Website, CLI modları (`--doctor` vb.), dosyaya export, prompt'lar
- Hazır rapor tool'ları, güvenlik kontrol kataloğu, mitigation (kullanıcının AI'ı arama tool'larıyla kurar)
- Politika motoru: Tier-0 koruması, OU yazma kapsamı, attribute allow/deny listeleri, risk puanı
- Entra ID / Microsoft Graph; şema değişiklikleri; ACL ve GPO düzenleme
- Barındırılan (hosted) servis, HTTP transport, çok kullanıcılı web uygulaması
- Host seviyesinde veri toplama (oturumlar, yerel adminler — SMB/RPC ile makinelere bağlanma)
- Binary dağıtım ve kod imzalama (§12)
- Telemetri: araç hiçbir yere veri göndermez (tek dış iletişim, istemcinin kendi LLM bağlantısıdır)

---

## 2. Alınan kararlar

| # | Konu | Karar | Gerekçe |
|---|---|---|---|
| 1 | Dağıtım | Yerel **stdio** MCP. Dağıtım **yalnızca kaynak kod**; doküman repodaki README. Website yok (2026-11-29) | Herkes kendi ortamında derler ve çalıştırır; hosting, OAuth, çok kiracılılık yok |
| 2 | Kullanım | Tek kurum, iç araç | Basit kimlik modeli |
| 3 | Kapsam | Yalnızca on-prem AD | Entra sonradan eklenebilir |
| 4 | AD katmanı | **PowerShell ActiveDirectory modülü** (+ GroupPolicy, LAPS), ADWS (9389) üzerinden. **Tek istisna** (2026-11-29): güvenlik tanımlayıcısı (owner, DACL, SACL) yazımı ve SACL okuması .NET `System.DirectoryServices.DirectoryEntry` ile, LDAP üzerinden (Kerberos, imzalı ve şifreli), nesneye `<GUID=…>` ile bağlanarak ve yalnızca değişen bölümleri SD flags (`SecurityMasks`) ile yazarak | Hazır, Microsoft destekli; LDAP signing/channel binding dertleri yok. İstisnanın gerekçesi (lab spike 2026-11-29): `Set-ADObject` yalnızca DACL'ı yazıyor; AD PSDrive + `Set-Acl` owner/SACL'ı yazıyor ama kaçışlı DN'lerde ("bad syntax") ve joker karakterlerde başarısız; `DirectoryEntry` üçünü de her nesnede doğru yazdı |
| 5 | Protokol katmanı | **C# / .NET 10 LTS + resmi MCP C# SDK** (`ModelContextProtocol` 2.x) | PowerShell .NET üzerinde; tipli parametre bağlama |
| 6 | PowerShell hosting | `Microsoft.PowerShell.SDK` 7.6 (.NET 10 tabanlı), süreç içi **tek runspace, seri yürütme**; hedef `net10.0-windows` | Modül bir kez yüklenir; `AddCommand/AddParameter` ile injection imkânsız; paralel runspace'ler ADWS hatası verdi (spike 2) |
| 7 | Kimlik | MCP'yi başlatan Windows kullanıcısının Kerberos bileti | Yetkiyi AD ACL'leri zorlar, AD logları gerçek admini gösterir, parola saklanmaz |
| 8 | Varsayılan mod | **Read-only**; edit tool'ları yalnızca config ile açılan `ReadWrite` modda kayıt edilir | Yazma bilinçli açılır; karar değil, kurulum ayarı |
| 9 | Lisans / barındırma | Açık kaynak, **Apache-2.0**. Önce yerel git, sonra GitLab (2026-11-29) | İzin verici + açık patent lisansı |
| 10 | Kod imzalama | **Yok** — binary dağıtılmıyor (2026-11-29) | Kullanıcı kaynaktan kendisi derler; `.pfx` gerekmez |
| 11 | Çoklu domain | v1'den itibaren **birden fazla domain/forest** profili. Trust'ı olmayan forest için ayrı kurulum (2026-11-29) | Lab'da çoklu domain/forest var; trust senaryoları test edilebilir. Stdio sunucu istemcinin kimliğiyle çalışır; başka kimlik saklanmış parola gerektirirdi |
| 12 | Test ortamı | Mevcut lab + ActiveDirectoryMCP'ye ayrılmış yönetim sunucusu (§9) | Domain üyesi, RSAT ve MCP istemcisi aynı makinede: hedef kullanımın aynısı |
| 13 | MCP'nin rolü (2026-11-29) | **Karar vermez.** Politika motoru, Tier-0 koruması, OU kapsamı, attribute listeleri, risk puanı yok | Kullanan zaten admin; analiz ve kararlar kullanıcının AI'ında. MCP bir güvenlik sınırı değildir (§6) |
| 14 | Okuma (2026-11-29) | **Kısıt yok**: parola, LAPS, BitLocker dahil adminin AD'den okuyabildiği her attribute döner | Admin bu verileri zaten görebilir; yasaklı liste gereksiz karmaşıklık |
| 15 | Değişiklik akışı (2026-11-29) | **Tek adım + `dryRun`**: tool değişikliği doğrudan yapar, önceki/sonraki değerleri döner ve değişiklik kaydına yazar. Plan/apply motoru ve native onay penceresi yok | Onay, istemcinin kendi tool onayı; `dryRun` önizleme sağlar |
| 16 | Silme (2026-11-29) | Nesne silme ve Recycle Bin'den geri yükleme **dahil** | Edit kapsamının parçası; karar kullanıcıda |
| 17 | Kapsam (2026-11-29) | **Yalnızca MCP sunucusu**: arama/detay + edit + rollback. Raporlar, güvenlik kontrolleri, mitigation, website, CLI modları, export yok | Ürün bir MCP; analiz kullanıcının AI'ında |
| 18 | Rollback (2026-11-29) | `ad_rollback_change(changeId)`: MCP'nin yaptığı bir değişikliği kayıtlı önceki değerlerle geri alır (§6.4) | Kullanıcının istediği ek yetenek; elle geri almaya gerek kalmaz |
| 19 | Dil (2026-11-29) | Tool adları, açıklamaları, parametre şemaları ve çıktılar **tamamen İngilizce**; README de İngilizce | LLM'ler için standart; açık kaynak kitlesi |
| 20 | GPO yönetimi (Faz 4, 2026-11-29) | Yalnızca **GroupPolicy modülünün resmi cmdlet'leriyle**: GPO oluşturma/silme/ad/durum, link (etkin/enforced/sıra), devralma engelleme, izin ve güvenlik filtreleme, **registry tabanlı** ayarlar (Administrative Templates), yedek/geri yükleme; hepsi rollback'li. Güvenlik ayarları (`GptTmpl.inf`: kullanıcı hakları, restricted groups, güvenlik seçenekleri), audit policy, script'ler, GPP (registry dahil), yazılım dağıtımı, WMI filtreleri ve site linkleri **kapsam dışı** | Bunlar için cmdlet yok; SYSVOL dosyalarını elle düzenlemek özel ve hataya açık kod olurdu. Piyasada rollback'li GPO yazan MCP yok (araştırma 2026-11-29) |
| 21 | Toplu rollback (Faz 4, 2026-11-29) | `ad_rollback_changes`: seçilen değişiklikleri (liste, zaman, ya da bu sunucu oturumu) en yeniden eskiye geri alır | Çok adımlı işler (GPO oluştur + ayarla + linkle) tek seferde geri alınabilsin |
| 22 | ACL düzenleme (Faz 5, 2026-11-29; owner ve SACL eklendi) | `ad_set_object_acl`: DACL'a ACE ekleme / tam eşleşen ACE'yi kaldırma, bir trustee'nin tüm açık ACE'lerini kaldırma, devralmayı kapatma (devralınanları açık kopyalara çevirerek veya atarak) / açma; **owner değiştirme**; **SACL'a denetim girdisi ekleme / tam eşleşeni kaldırma / bir trustee'nin tüm açık denetim girdilerini kaldırma**. ACE'ler .NET `CommonSecurityDescriptor` ile kanonik sırada düzenlenir; yazım §2 #4'teki istisna ile, yalnızca değişen bölümler. SACL okuma/yazma çağıranın DC'de `SeSecurityPrivilege` sahibi olmasını gerektirir (AD kararı). `ad_get_object_acl` `includeAudit` ile SACL'ı da döner. SACL devralma koruması ve primary group kapsam dışı | Yetki devri ve denetim ayarı adminin günlük işi; rollback değişen bölümleri önceki haline yazarak kesin |
| 23 | Nesne oluşturma (Faz 5, 2026-11-29) | `ad_create_object` (herhangi bir sınıf, `New-ADObject`; contact, subnet gibi configuration NC nesneleri dahil), `ad_create_computer` (`New-ADComputer`), `ad_create_service_account` (gMSA, `New-ADServiceAccount`; KDS kök anahtarı gerekir), `ad_create_password_policy` (FGPP, `New-ADFineGrainedPasswordPolicy`, uygulanacak gruplar/kullanıcılar dahil) | Resmi cmdlet'ler; rollback mevcut "oluşturma → silme" yolundan |
| 24 | Okuma eklemeleri (Faz 5, 2026-11-29) | `ad_get_replication_status` (`Get-ADReplicationPartnerMetadata`, `Get-ADReplicationFailure`, domain kapsamı), `ad_get_last_logon` (her DC'den replikasyon olmayan `lastLogon`, `badPwdCount`, `badPasswordTime`), `ad_get_laps_password` (`Get-LapsADPassword -AsPlainText`: Windows LAPS şifreli ve düz metin, eski Microsoft LAPS; LAPS modülü Windows'ta yerleşik ve PS7 uyumlu) | Veri döner, yorum yok (§2 #13–14). Şifreli LAPS çözme lab'da yönetim sunucusu LAPS istemcisi yapılarak doğrulandı (§9) |

### Doğrulanan teknik bilgiler (2026-11-29)
- Resmi C# SDK **1.0** Mart 2026'da (spec 2025-11-25), **2.0** Temmuz 2026'da (spec 2026-07-28) çıktı; güncel sürüm **2.4.0**. Hedefler: net8.0, net9.0, net10.0, netstandard2.0. Kaynaklar: [v1.0 duyurusu](https://devblogs.microsoft.com/dotnet/release-v10-of-the-official-mcp-csharp-sdk/), [sürümler](https://github.com/modelcontextprotocol/csharp-sdk/releases).
- MCP spec **2026-07-28**: oturum/handshake kaldırıldı; sunucudan başlatılan elicitation yerine **MRTR** (`input_required` sonucu, istemci isteği yanıtlarla tekrarlar); MCP Logging, Sampling ve Roots *deprecated*. Kaynak: [changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog).
- `ActiveDirectory` modülü PowerShell 7 ile **native uyumlu**; `GroupPolicy` modülü **"Untested with Compatibility Layer"** → Faz 0 spike 2'de `-SkipEditionCheck` ile native çalıştığı doğrulandı. Kaynak: [PS7 modül uyumluluğu](https://learn.microsoft.com/powershell/windows/module-compatibility?view=windowsserver2025-ps).
- PowerShell 7.6, .NET 10 (LTS) üzerine kurulu. Kaynak: [5.1 ve 7.x farkları](https://learn.microsoft.com/powershell/scripting/whats-new/differences-from-windows-powershell?view=powershell-7.6).

**Spec değişikliklerinin bize etkisi:**
- Loglama MCP üzerinden değil, **stderr + yerel dosya** üzerinden yapılır (stdout yalnızca JSON-RPC'ye ayrılır).
- Onay istemcinin tool onayıdır; MRTR/elicitation kullanılmaz.
- Uzun sorgular için Tasks eklentisi v1'de kullanılmaz; senkron çalışma + zaman aşımı + cursor ile sayfalama.

---

## 3. Mimari

```
┌──────────────────────── Adminin makinesi (PAW / jump server) ────────────────────────┐
│                                                                                       │
│  MCP istemcisi (Claude Desktop / Claude Code / VS Code / Cursor)                      │
│        │  stdio (JSON-RPC)                                                            │
│        ▼                                                                              │
│  ActiveDirectoryMCP.exe  (.NET 10 — adminin kendi Windows oturumuyla çalışır)         │
│   ├─ MCP katmanı (ModelContextProtocol SDK): tools · resources                        │
│   ├─ Sorgu katmanı: kimlik çözme, attribute seçimi, limitler, cursor sayfalama        │
│   ├─ Edit katmanı: dryRun · önce oku → uygula → sonra oku · rollback                  │
│   ├─ Yürütme katmanı: tek PowerShell runspace, seri (ActiveDirectory, GroupPolicy)    │
│   └─ Değişiklik kaydı + audit log (JSONL)                                             │
│        │ ADWS 9389 (Kerberos)              │ SMB — SYSVOL (salt okuma)                │
└────────┼───────────────────────────────────┼──────────────────────────────────────────┘
         ▼                                   ▼
   Domain Controller'lar               \\<domain>\SYSVOL
```

### Katmanların sorumlulukları
- **MCP katmanı:** Tool/resource tanımları, girdi şemaları, yapılandırılmış çıktı. İş mantığı içermez.
- **Sorgu katmanı:** Tek `identity` parametresini nesneye çözer, istenen attribute'ları ister, sonuç limitlerini ve sayfalamayı uygular. Veriyi yorumlamaz.
- **Edit katmanı:** Her edit için hedefin önceki halini okur; `dryRun` ise yalnızca farkı döner, değilse uygular, sonraki hali okur ve ikisini değişiklik kaydına yazar. Rollback bu kayıttan ters işlemi üretir. İzin/risk kararı vermez; yetkiyi AD ACL'leri belirler.
- **Yürütme katmanı:** Yalnızca allowlist'teki cmdlet'leri `AddCommand().AddParameter()` ile çağırır. `AddScript`, `Invoke-Expression` ve string birleştirme **yasak**.

---

## 4. Proje yapısı

```
/
├─ PLAN.md · CLAUDE.md · README.md · LICENSE · NOTICE · SECURITY.md
├─ global.json · Directory.Build.props · Directory.Packages.props
├─ ActiveDirectoryMCP.slnx
├─ src/
│  ├─ ActiveDirectoryMCP.Server/       # Program.cs, MCP host, DI, tool sınıfları (Tools/Search, Tools/Edit)
│  ├─ ActiveDirectoryMCP.Core/         # modeller, config, sorgu ve edit katmanı, değişiklik kaydı, rollback
│  └─ ActiveDirectoryMCP.PowerShell/   # seri runspace executor, cmdlet allowlist, PSObject → DTO eşleme, hata eşleme
├─ tests/
│  ├─ ActiveDirectoryMCP.Tests/        # xUnit v3 (Microsoft.Testing.Platform); sahte executor ile (AD gerektirmez)
│  └─ lab/                # Seed-Lab.ps1 + lab'a karşı entegrasyon testleri (lab değerleri gitignore'lu config'te)
├─ docs/                  # faz notları, spike sonuçları
└─ scripts/               # geliştirme ortamı kontrolü (CI: GitLab'a taşınınca .gitlab-ci.yml)
```

---

## 5. Teknik tasarım detayları

### 5.1 PowerShell yürütme katmanı
- `IAdCommandExecutor` arayüzü → testlerde sahte implementasyon, üretimde `SerialRunspaceExecutor`.
- **Tek runspace, seri yürütme** (kuyruk). Paralel runspace'lerde AD modülü ADWS "invalid enumeration context" / bağlantı hataları verdi; tek runspace'te 40/40 başarılı, çağrı başına ~20 ms (Faz 0 spike 2, `docs/spikes.md`). Kök neden modülün süreç genelindeki statik oturum önbelleği (`ADSessionCache`); 4 ayrı süreç aynı anda 1200/1200 başarılı. DLL'i C#'tan doğrudan kullanmak bunu çözmez (aynı statik durum, internal API). Paralellik gerekirse tek runspace'li worker süreçler `IAdCommandExecutor` arkasına eklenir.
- `InitialSessionState.CreateDefault2()` + `ImportPSModule("ActiveDirectory")`. SDK yerleşik modül manifestlerini `runtimes\win\lib\net10.0\Modules` altına koyar; publish sırasında `$PSHOME\Modules`'a (uygulama dizini) kopyalanır. `GroupPolicy` `-SkipEditionCheck` ile .NET 10 içine native yüklenir (compat proxy yerine; 20–60 ms, `Get-GPO`/`Get-GPOReport` çalışıyor).
- `ADPS_LoadDefaultDrive=0`: AD modülü `AD:` sürücüsünü kurmaz (kullanılmıyor; import'u ve ilk çağrıyı hızlandırır).
- Runspace `NoLanguage` modunda çalışır; AD ve GroupPolicy (`-SkipEditionCheck`) bu modda çalışıyor (spike 2).
- Cmdlet adları derleme zamanında sabit bir allowlist'ten gelir; LLM'den gelen değerler yalnızca **parametre değeri** olarak bağlanır.
- Geçici ADWS hataları ("invalid enumeration context", "connection ... unavailable", "Unable to contact the server") bir kez yeniden denenir; edit'lerde yalnızca okuma adımları yeniden denenir.
- Her komutta `-Server <pinlenmiş DC>`: bir edit'in önceki/sonraki okuması ve uygulaması **aynı DC'ye** gider (replikasyon gecikmesi yüzünden yanlış "önceki hal" okunmasın). DC, domain profili başına oturum boyunca sabitlenir.
- Çoklu domain: tool'lar opsiyonel `domain` parametresi alır (yoksa varsayılan profil). Forest genelinde arama Global Catalog üzerinden (`-Server <dc>:3268`) yapılır; GC'de olmayan attribute'lar için ilgili domain'e yönlendirilir.
- Komut başına zaman aşımı (`CancellationToken` → `PowerShell.Stop()`).
- Sonuçlar `PSObject` üzerinden okunur; AD modülü assembly'sine derleme zamanında bağımlılık yok.
- Hata eşleme: `ADIdentityNotFoundException`, `UnauthorizedAccessException`, ADWS bağlantı ve limit hataları → anlaşılır MCP tool hatası (`isError: true`). AD'nin kendi hata mesajı kaybolmadan döner.

### 5.2 Tool tasarım ilkeleri
- Görev odaklı, makul sayıda tool, `ad_` önekli snake_case isimler.
- Dar tipli girdiler (enum, sınırlı string), `outputSchema`'lı yapılandırılmış çıktı.
- Annotation'lar: `readOnlyHint`, `destructiveHint`, `idempotentHint` doğru işaretlenir.
- **Dinamik tool listesi:** Read-only modda edit tool'ları hiç kayıt edilmez.
- Tek `identity` parametresi: sAMAccountName, UPN, DN, SID veya GUID kabul edilir; belirsizse hata + adaylar.
- `attributes` parametresi: istenen attribute'lar aynen döner (kısıt yok, §2 #14). Varsayılan küçük bir set; `*` açıkça istenebilir.
- Çıktı bütçesi: bir sorguda en fazla `MaxResults` nesne okunur (fazlası `truncated` + not); sayfa başına varsayılan 50; sonraki sayfa için `nextCursor` (sunucu sürecindeki kısa ömürlü önbellek, 15 dk). `*` istendiğinde 1 KB'tan büyük ikili değerler ve 200'den fazla değerli attribute'lar özetlenir; adıyla istenince tam döner.
- Şema uyumluluğu (Faz 1): yapılandırılmış sonuçta null alanlar açıkça yazılır (şemada `required`); `tools/list` filtresi `"type": [T, "null"]` yapısını isteğe bağlı girdilerde tek tipe, diğerlerinde `anyOf`'a çevirir (tek tipli şema bekleyen istemciler için; Inspector "schema portability" uyarısı 0).
- Ham LDAP filtresi `ad_search_objects`'te serbestçe kabul edilir (uzunluk limiti dışında). Sunucunun kendi kurduğu filtrelere gömülen değerler (ör. isim araması) RFC 4515'e göre escape edilir; AD modülünün `-Filter` dili string birleştirmeyle kurulmaz. Bu bir yetki kontrolü değil, doğruluk kuralıdır.
- Grup üyeleri (`ad_get_group_members`): **`Get-ADGroupMember [-Recursive]`** + kendi sonuç limitimiz (karar A, 2026-11-29). Spike 2: cmdlet 5000 üye üstünde (ve birincil grup üyeleri sayıldığı için 5000+ kullanıcılı domain'de Domain Users için) "size limit exceeded" ile tamamen düşer. Bu durumda tool anlaşılır bir hata döner ve aynı veriye `ad_search_objects` ile ulaşma yolunu belirtir: `(memberOf:1.2.840.113556.1.4.1941:=<DN>)` ve `(primaryGroupID=<RID>)` filtreleri. `-Recursive` yalnızca yaprak üyeleri döner, well-known SID FSP'lerini atlar; tool açıklamasında yazılır. `ad_get_member_of` matching-rule-in-chain kullanır (bu karardan etkilenmez).

### 5.3 Konfigürasyon
`appsettings.json` (exe yanında) → `%APPDATA%\ActiveDirectoryMCP\config.json` → `ADMCP__*` ortam değişkenleri (sonraki öncekini ezer; `ADMCP__Limits__MaxResults=500` → `ActiveDirectoryMCP:Limits:MaxResults`).
Repoda yalnızca örnek config bulunur; ortama özel dosyalar (`appsettings.local.json`, lab domain adları, IP'ler) `.gitignore` ile dışarıda tutulur.

```jsonc
{
  "ActiveDirectoryMCP": {
    "Mode": "ReadOnly",                 // ReadOnly | ReadWrite
    "Domains": [                        // opsiyonel; boşsa makinenin domain'i. Kısıt değildir: erişilebilen her domain sorgulanabilir
      { "Name": "corp.example", "Server": null, "Default": true },          // Name = DNS adı; Server boşsa ADWS DC'si bulunup sabitlenir
      { "Name": "child.corp.example", "Server": "dc01.child.corp.example" }
    ],
    "Limits": {
      "MaxResults": 1000,               // bir sorguda okunan en fazla nesne; fazlası "truncated"
      "DefaultPageSize": 50,
      "CommandTimeoutSeconds": 60
    },
    "Audit": { "Enabled": true, "Path": "%LOCALAPPDATA%\\ActiveDirectoryMCP\\audit" },
    "Changes": { "Path": "%LOCALAPPDATA%\\ActiveDirectoryMCP\\changes" }   // değişiklik kaydı (rollback), §6.6
  }
}
```

### 5.4 Ortam bilgisi
Ayrı bir CLI modu yoktur. `admcp://config/effective` resource'u etkin modu, domain profillerini, pinlenmiş DC'leri, çalışan kimliği ve AD/GroupPolicy modül durumunu döner; ortam hataları (modül yok, ADWS'ye erişilemiyor) tool sonucunda anlaşılır hata olarak görünür.

---

## 6. Güvenlik yaklaşımı

### 6.1 Temel ilke ve kabul edilen risk
ActiveDirectoryMCP bir **güvenlik sınırı değildir**. Admin onu kendi yetkili hesabıyla, riskleri bilerek çalıştırır; yapabildiği her şeyi AD ACL'leri belirler. Aynı oturumda shell erişimi olan bir ajan (ör. Claude Code) MCP'yi atlayıp AD'ye veya config dosyasına doğrudan erişebilir; bu risk kabul edildi (2026-11-29). Okuma kısıtı, Tier-0 koruması ve benzeri kararlar MCP'de yoktur (§2 #13–14).

### 6.2 Kalan mekanizmalar (karar değil, güvenli kullanım için)
| Konu | Mekanizma |
|---|---|
| LLM hatası / halüsinasyon | `dryRun`, istemcinin tool onayı, sonuçta önceki/sonraki değerler, `ad_rollback_change`, varsayılan ReadOnly |
| Bağlam taşırma / DoS | Sonuç limitleri, cursor ile sayfalama, zaman aşımı |
| PowerShell/LDAP injection | `AddCommand/AddParameter`, cmdlet allowlist, kurulan filtrelerde RFC 4515 escape |
| AD verisi üzerinden prompt injection | Serbest metin attribute'ları (`description`, `info`, `comment`…) veri olarak döner; tool açıklamaları bunun talimat olmadığını belirtir. Karar yine kullanıcının AI'ında |
| Tedarik zinciri | Yalnızca kaynak kod dağıtımı; merkezi paket yönetimi; GitLab'a taşınınca bağımlılık ve SAST taraması (§12) |

### 6.3 Edit akışı
Her edit tool'u:
1. Hedefi `identity` ile çözer ve pinlenmiş DC'den ilgili attribute'ların **önceki** halini okur.
2. `dryRun=true` ise yalnızca önceki hal ile istenen hali döner, AD'ye dokunmaz.
3. Değilse değişikliği uygular, **sonraki** hali okur, `changeId` üretir.
4. Hedefin GUID'ini, işlem türünü ve önceki/sonraki değerleri değişiklik kaydına yazar; aynı bilgiyi tool sonucunda döner.

### 6.4 Rollback
`ad_rollback_change(changeId, dryRun, force)` değişiklik kaydından ters işlemi üretir ve normal bir edit gibi uygular (kendi `changeId`'siyle, orijinale bağlı olarak kaydedilir). Hedef GUID ile bulunur; araya giren taşıma/yeniden adlandırma rollback'i bozmaz.

| Orijinal işlem | Ters işlem |
|---|---|
| Attribute değişikliği | Önceki değerler geri yazılır (önce yoksa attribute temizlenir) |
| Nesne oluşturma | Oluşturulan nesne silinir |
| Silme | Recycle Bin'den geri yüklenir (Recycle Bin kapalıysa geri alınamaz) |
| Geri yükleme | Nesne yeniden silinir |
| Taşıma / yeniden adlandırma | Eski konuma / ada döner |
| Grup üyeliği ekleme / çıkarma | Ters yönde çıkarma / ekleme |
| Enable / disable, son kullanma tarihi | Kayıttaki önceki duruma döner (ters eylem değil: zaten etkin bir hesabı "enable" etmenin rollback'i hesabı devre dışı bırakmaz); son kullanma tarihi ham `accountExpires` değeriyle geri yazılır |
| Korumalı nesne (ProtectedFromAccidentalDeletion) | Oluşturmanın rollback'i korumayı kaldırıp siler; `removeProtection` ile yapılan silmenin rollback'i geri yükleyip korumayı yeniden koyar |
| Unlock, parola sıfırlama | **Geri alınamaz** (eski kilit/parola bilinmez); tool bunu açıkça bildirir |
| GPO oluşturma | GPO silinir (silme yoluyla: önce yedek alınır, yani bu da geri alınabilir) |
| GPO silme | Silmeden önce `Backup-GPO` ve GPO'nun linkleri (hedef, sıra, etkin, enforced) kaydedilir. Geri alma: gPC nesnesi ve alt nesneleri Recycle Bin'den (`Restore-ADObject`), sonra `Restore-GPO -BackupId` (SYSVOL, ayarlar, izinler; **aynı GUID**), sonra `New-GPLink` ile linkler. Recycle Bin kapalıysa geri alınamaz (lab spike 2026-11-29) |
| GPO adı / durumu, link, devralma engelleme | gPC veya bağlandığı nesnenin attribute'ları (`displayName`, `flags`, `gPLink`, `gPOptions`) önceki değerlerine yazılır (attribute değişikliği gibi kaydedilir) |
| GPO izni | Trustee'nin önceki izin seviyesi geri verilir; önceden yoksa `Set-GPPermission -PermissionLevel None -Replace` |
| GPO registry ayarı | Değerin önceki hali: yoksa `Remove-GPRegistryValue`, değer varsa önceki değer ve tip, "disabled" ise `-Disable` |
| GPO geri yükleme (`ad_restore_gpo`) | Geri yüklemeden hemen önce alınan yedekten `Restore-GPO` |
| ACL değişikliği (`ad_set_object_acl`) | Değişen bölümler (owner, DACL, SACL) değişiklikten önceki halleriyle geri yazılır; tutarlılık kontrolü bu bölümlerin şu anki halini kayıttaki sonraki halle karşılaştırır |
| Bilgisayar, gMSA, FGPP, genel nesne oluşturma | Oluşturulan nesne silinir (korumalıysa önce koruma kaldırılır) |
| Toplu (`ad_rollback_changes`) | Seçilen değişiklikler en yeniden eskiye geri alınır. Zaten geri alınanlar ve seçim içinde birbirini götüren değişiklik + rollback çiftleri atlanır, geri alınamayanlar raporlanır; ilk hatada durur ve kalanları bildirir |

GPO ayarı, izni ve geri yükleme değişikliklerinden önce ayrıca `Backup-GPO` ile bir güvenlik yedeği alınır; yedek kimliği değişiklik kaydındadır ve `ad_restore_gpo` ile GPO'nun o anki hali bütünüyle geri getirilebilir. Yedekler `<Changes:Path>\gpo-backups` altında durur. Her değişiklik kaydı sunucu sürecinin oturum kimliğini de taşır (`session`); "bu oturumda yaptığım her şeyi geri al" buna dayanır.

Hedefin şu anki hali kayıttaki "sonraki" halden farklıysa (değişiklikten sonra başka biri değiştirmiş), rollback uygulamaz; farkı döner. `force=true` ile yine de uygulanır. Bu bir yetki kararı değil, veri tutarlılığı kontrolüdür.

### 6.5 Parola sıfırlama
`ad_reset_password` verilen parolayı kullanır; verilmezse kriptografik rastgele üretir ve **sonuçta döner**. "Sonraki oturumda değiştir" opsiyoneldir.

### 6.6 Değişiklik kaydı ve audit
- Değişiklik kaydı: `%LOCALAPPDATA%\ActiveDirectoryMCP\changes\<changeId>.json` (config: `Changes:Path`), değişiklik başına bir dosya: zaman, Windows kimliği, tool, işlem, domain, pinlenmiş DC, hedef GUID ve DN, **tipli** önceki/sonraki değerler (`{"t":"s|i|n|b|d|g|x","v":..}`; tarih ve binary aynen geri yazılabilsin diye), ters işlem için ayrıntılar, `reversible`, `rollbackOf` / `rolledBackBy`. Rollback bu kayıtları okur; süreç yeniden başlasa da çalışır. Parolalar kaydedilmez.
- Audit: `%LOCALAPPDATA%\ActiveDirectoryMCP\audit\audit-YYYYMMDD.jsonl`: zaman, Windows kimliği, tool, argümanlar (adı `password` içeren argümanların değeri `***`), hata, süre, `changeId`.
- Hash zinciri yok: aynı kullanıcı dosyayı yeniden yazabildiği için kurcalama tespiti sağlamaz. Kalıcı kayıt AD tarafındadır (4738, 4728, 5136…).

### 6.7 Veri gizliliği
README'de açıkça belirtilecek: Tool çıktıları (parola/LAPS gibi alanlar dahil, istenirse) istemcinin kullandığı LLM sağlayıcısına gider. Bu kullanıcının sorumluluğundadır; MCP maskeleme yapmaz.

---

## 7. Tool kataloğu (v1)

### 7.1 Arama / detay — salt okuma (Faz 1)
| Tool | Açıklama | Altyapı |
|---|---|---|
| `ad_search_objects` | Yapılandırılmış arama (tür, isim, OU, enabled, attribute koşulları) + opsiyonel ham LDAP filtresi, istenen attribute'lar, cursor | `Get-ADObject` |
| `ad_get_object` | Kimliğe göre herhangi bir nesne, istenen attribute'larla | `Get-ADObject` |
| `ad_get_user` / `ad_get_computer` / `ad_get_group` | Tür odaklı detay (tipli alanlar) | `Get-ADUser` / `Get-ADComputer` / `Get-ADGroup` |
| `ad_get_group_members` | Doğrudan veya iç içe üyeler, kendi limitimizle (§5.2) | `Get-ADGroupMember [-Recursive]` |
| `ad_get_member_of` | Doğrudan + iç içe grup üyelikleri | `Get-ADGroup -LDAPFilter` (matching rule in chain) |
| `ad_get_ou_tree` | OU hiyerarşisi, nesne sayıları, GPO bağları | `Get-ADOrganizationalUnit` |
| `ad_get_domain_info` | Domain/forest, fonksiyonel seviye, DC'ler, FSMO, site'lar, trust'lar | `Get-ADDomain`, `Get-ADForest`, `Get-ADDomainController`, `Get-ADTrust` |
| `ad_get_password_policy` | Varsayılan + FGPP + kullanıcıya uygulanan | `Get-ADDefaultDomainPasswordPolicy`, `Get-ADFineGrainedPasswordPolicy`, `Get-ADUserResultantPasswordPolicy` |
| `ad_get_object_acl` | Owner, DACL, SDDL; GUID'ler isme çözülmüş (yorum/işaretleme yok) | `Get-ADObject -Properties nTSecurityDescriptor -Server <pinlenmiş DC>` → `DirectoryObjectSecurity` API'si (PSObject tip verisine güvenilmez, spike 2) + schema/extended-rights eşleme |
| `ad_get_attribute_history` | Hangi attribute ne zaman, hangi DC'de değişti | `Get-ADReplicationAttributeMetadata` |
| `ad_list_gpos` / `ad_get_gpo_report` | GPO listesi, bağlar, ayar özeti | `Get-GPO`, `Get-GPOReport` (veya LDAP + SYSVOL yedeği) |
| `ad_list_deleted_objects` | AD Recycle Bin içeriği | `Get-ADObject -IncludeDeletedObjects` |

### 7.2 Edit — yalnızca ReadWrite modda (Faz 2)
Hepsi `dryRun` destekler ve önceki/sonraki değerleri döner (§6.3).

| Tool | Açıklama | Altyapı |
|---|---|---|
| `ad_create_user` / `ad_create_group` / `ad_create_ou` | Nesne oluşturma | `New-ADUser`, `New-ADGroup`, `New-ADOrganizationalUnit` |
| `ad_set_attributes` | Herhangi bir attribute için replace / add / remove / clear | `Set-ADObject` |
| `ad_set_account_state` | Enable / disable / unlock / son kullanma tarihi ayarlama-temizleme | `Enable-ADAccount`, `Disable-ADAccount`, `Unlock-ADAccount`, `Set-ADAccountExpiration`, `Clear-ADAccountExpiration` |
| `ad_reset_password` | Parola sıfırlama (§6.5) | `Set-ADAccountPassword -Reset`, `Set-ADUser -ChangePasswordAtLogon`, `Unlock-ADAccount` |
| `ad_set_group_membership` | Üye ekleme/çıkarma; zaten istenen durumdaki üyeler atlanır ve bildirilir; başka forest'taki üye `<SID=...>` ile eklenir (FSP) | `Set-ADObject -Add/-Remove @{member=...}` (FSP ve büyük gruplarla tutarlı; `Add-ADGroupMember` yerine) |
| `ad_move_object` / `ad_rename_object` | Taşıma, yeniden adlandırma | `Move-ADObject`, `Rename-ADObject` |
| `ad_delete_object` | Silme (konteynerler için açık `recursive`; korumalı nesne için açık `removeProtection` parametresi, verilmezse AD hatası + açıklama) | `Remove-ADObject`, `Set-ADObject -ProtectedFromAccidentalDeletion` |
| `ad_restore_object` | Recycle Bin'den geri yükleme (objectGUID veya son bilinen ad; `newName`, `targetPath`) | `Restore-ADObject` |
| `ad_rollback_change` | MCP'nin yaptığı bir değişikliği geri alma (§6.4) | değişiklik kaydı + yukarıdaki cmdlet'ler |
| `ad_list_changes` | Bu makinedeki değişiklik kayıtları (önceki/sonraki değerler, rollback durumu) | yerel değişiklik kaydı |

### 7.4 GPO — Faz 4
Okuma (her modda): `ad_get_gpo` (durum, sürümler, WMI filtresi, linkler, izinler), `ad_get_gpo_inheritance` (bir OU'nun veya domain'in doğrudan ve devralınan GPO'ları, etkin sıra, engelleme), `ad_get_gpo_registry_value` (bir GPO'daki registry tabanlı ayarın hali).

Edit (yalnızca ReadWrite; hepsi `dryRun`, önceki/sonraki hal, değişiklik kaydı, rollback):

| Tool | Açıklama | Altyapı |
|---|---|---|
| `ad_create_gpo` | GPO oluşturma (açıklama, starter GPO) | `New-GPO` |
| `ad_delete_gpo` | GPO silme (önce yedek + link kaydı) | `Backup-GPO`, `Remove-GPO` |
| `ad_set_gpo` | Ad değiştirme, durum (tüm ayarlar / kullanıcı / bilgisayar kapalı) | `Rename-GPO`, gPC `flags` |
| `ad_set_gpo_link` | Linkleme, link güncelleme (etkin, enforced, sıra), link kaldırma; OU ve domain | `New-GPLink`, `Set-GPLink`, `Remove-GPLink` |
| `ad_set_gpo_inheritance` | Bir OU'da / domain'de devralmayı engelleme veya açma | `Set-GPInheritance` |
| `ad_set_gpo_permission` | Trustee izni (GpoRead, GpoApply, GpoEdit, GpoEditDeleteModifySecurity, None); güvenlik filtreleme | `Get-GPPermission`, `Set-GPPermission` |
| `ad_set_gpo_registry_value` | Registry tabanlı ayar: değer yazma, "disabled", kaldırma | `Get-GPRegistryValue`, `Set-GPRegistryValue`, `Remove-GPRegistryValue` |
| `ad_backup_gpo` / `ad_restore_gpo` | Yedek alma; bir yedekten geri yükleme | `Backup-GPO`, `Restore-GPO` |
| `ad_rollback_changes` | Toplu rollback (§6.4) | değişiklik kaydı |

### 7.5 Faz 5
| Tool | Açıklama | Altyapı |
|---|---|---|
| `ad_set_object_acl` (edit) | ACE ekleme/kaldırma, trustee temizleme, devralmayı kapatma/açma, owner, SACL denetim girdileri; `dryRun`, rollback | `CommonSecurityDescriptor`, `DirectoryEntry` + `SecurityMasks` (§2 #4 istisnası) |
| `ad_create_object` (edit) | Herhangi bir sınıftan nesne | `New-ADObject` |
| `ad_create_computer` (edit) | Önceden oluşturulmuş bilgisayar hesabı | `New-ADComputer` |
| `ad_create_service_account` (edit) | gMSA | `New-ADServiceAccount` |
| `ad_create_password_policy` (edit) | Fine-grained password policy | `New-ADFineGrainedPasswordPolicy` |
| `ad_get_replication_status` | DC'lerin gelen replikasyon partnerleri, son başarı/deneme, ardışık hata; son hatalar | `Get-ADReplicationPartnerMetadata`, `Get-ADReplicationFailure` |
| `ad_get_last_logon` | Her DC'den `lastLogon`, `badPwdCount`, `badPasswordTime`; en yenisi | `Get-ADDomainController`, `Get-ADObject -Server <her DC>` |
| `ad_get_laps_password` | Windows LAPS / eski LAPS parolası, hesap, son değişim, son kullanma, şifre çözme durumu; istenirse geçmiş | `Get-LapsADPassword` |

### 7.3 Resources
- `admcp://config/effective` (§5.4), `admcp://changes/{changeId}`

---

## 8. Güvenlik kontrolleri kataloğu — kaldırıldı (2026-11-29)

v0.2'deki kontrol kataloğu (KRB/DEL/PRIV/ACCT/DOM/ACL/GPO/PKI) ve mitigation fazı plandan çıkarıldı. Tespit ve düzeltme kararları kullanıcının AI'ının işidir; gerekli veriyi §7.1 tool'ları sağlar, düzeltmeleri §7.2 tool'ları yapar.

---

## 9. Lab ortamı

**Mevcut lab kullanılacak.** Elimizde olanlar: birden fazla domain/forest (iki yönlü forest trust dahil), zafiyetli nesne oluşturma izni, ActiveDirectoryMCP'ye ayrılmış bir yönetim sunucusu. AD CS yok.

İş akışı (2026-11-29'da güncellendi):
- **Geliştirme makinesi (T3; Windows Server 2019, .NET 10 SDK):** Kod yazma, derleme, birim testler. Domain üyesi değil ve lab ağına doğrudan yolu yok; AD'ye karşı çalıştırma burada yapılmaz.
- **Lab yönetim makinesi (ActiveDirectoryMCP'ye ayrılmış yönetici sunucusu, 2026-11-29'da kuruldu):** Lab domain'ine üye; RSAT AD + GPMC + DNS, Node LTS, Git ve Claude Code kurulu. İki ağa bağlı: lab ağı (DC trafiği) ve geliştirme makinesinin LAN'ı (internet ve yönetim). LAN tarafında gelen RDP/WinRM/SMB yalnızca geliştirme makinesinden kabul edilir; IP forwarding kapalı; lab adları NRPT ile lab DNS'inden çözülür. Gerçek hedef senaryonun aynısıdır: admin kendi kimliğiyle, MCP istemcisi ve ActiveDirectoryMCP aynı makinede.
- Geliştirme makinesinden erişim: WinRM, makinede tanımlı run-as uç noktası üzerinden (komutlar lab admin kimliği ve Kerberos ile çalışır, double-hop sorunu yok). Paket bu oturumla kopyalanır, entegrasyon testleri böyle tetiklenir. Uçtan uca testler RDP oturumunda Claude Code ile yapılır.
- Diğer lab makinelerine (DC'ler, başka ürünün collector sunucusu) yalnızca vCenter guest operations ile ulaşılır.
- Lab makinelerinde yalnızca Windows PowerShell 5.1 var; .NET runtime ve PowerShell 7 yok. Paket bu yüzden self-contained publish edilir (Faz 0 spike 3).
- Lab başka bir ürünün canlı testleriyle paylaşılıyor: yazma testleri yalnızca kendi test OU'sunda yapılır; sunucu, ağ ve servis ayarlarına dokunulmaz.
- **Snapshot'a dönülmez:** Çok DC'li domain'de tek DC'yi geri almak değişiklikleri geri getirmez (diğer DC'den yeniden replike olur), hepsini birden geri almak paylaşılan lab'ı bozar; tombstone lifetime kısa olduğu için eski DC snapshot'ı da kullanılamaz. Temizlik OU tabanlıdır.
- Lab'a özgü adlar, IP'ler ve kimlik referansları repoya girmez; yerel, commit edilmeyen notlarda tutulur.

Faz 0'da lab'da hazırlanacaklar:

| Hazırlık | Amaç |
|---|---|
| Test OU'su (örn. `OU=ActiveDirectoryMCP-Test`) | Seed ve edit testleri yalnızca bu alt ağaçta yapılır |
| 3 test hesabı: standart kullanıcı, test OU'suna delege edilmiş helpdesk, lab domain admin'i | AD ACL'lerinin MCP üzerinden doğru uygulandığını (yetkisiz işlemin AD hatasıyla döndüğünü) görmek |
| `tests/lab/Seed-Lab.ps1` | Test OU'sunda kullanıcılar, iç içe gruplar, limitimizi aşan büyük grup, forest'lar arası (FSP) üyelik, silinmiş nesneler ve çeşitli attribute'larla test verisi oluşturur; `-Cleanup` ile kendi OU'sunu siler |

`Seed-Lab.ps1` açık kaynak repoda yer alacağı için yanlış ortamda çalıştırılmaya karşı korumalı olacak: hedef domain adını `-LabDomain` ile açıkça isteyecek, yalnızca test OU'sunda çalışacak ve domain seviyesindeki ayarları ayrı bir `-IncludeDomainSettings` anahtarı olmadan değiştirmeyecek.

---

**LAPS testi (2026-11-29, kullanıcı onayıyla):** Yönetim sunucusu Windows LAPS istemcisi yapılır: yerel yapılandırma anahtarı (`HKLM\Software\Microsoft\Windows\CurrentVersion\LAPS\Config`, Microsoft'un test/geliştirme için ayırdığı kök; GPO veya domain geneli ayar yok), yalnızca bu iş için açılan ayrı bir yerel hesap (`AdministratorAccountName`; yerleşik Administrator'ın parolasına dokunulmaz), AD'de şifreli saklama. Bilgisayarın kendi LAPS alanlarına yazma izni yalnızca kendi bilgisayar nesnesine, `ad_set_object_acl` ile verilir (SELF: `ms-LAPS-Encrypted-Password-Attributes` okuma/yazma, `msLAPS-PasswordExpirationTime` yazma).

## 10. Test stratejisi
- **Birim (AD gerektirmez):** Sahte executor ile parametre bağlama, kimlik çözme, limitler, `dryRun` farkı, önceki/sonraki okuma, değişiklik kaydı, her işlem türü için ters işlem üretimi ve çakışma (`force`) davranışı, DTO eşleme, hata eşleme, RFC 4515 escape.
- **Entegrasyon (lab):** Her tool test OU'sundaki seed verisine karşı; her edit uygulanıp `ad_rollback_change` ile geri alınabiliyor mu; silme + geri yükleme; büyük grup ve FSP davranışı; yetkisiz hesapla AD hatasının doğru dönmesi.
- **Protokol:** MCP Inspector (`npx @modelcontextprotocol/inspector`), ardından gerçek istemciler (yönetim sunucusunda Claude Code). `tests/lab/Invoke-SmokeTest.ps1`: Inspector CLI ile her read-only tool'u seed verisine karşı çağırıp PASS/FAIL raporlar. `tests/lab/Invoke-EditTest.ps1`: sunucuyu ReadWrite modda tek süreç olarak başlatıp stdio üzerinden JSON-RPC konuşur; test OU'su altında bir çalışma OU'su açar, her edit tool'unu uygular ve geri alır, sonunda her şeyi rollback ile kaldırır. `tests/lab/Invoke-AdminTasksTest.ps1`: ACL düzenleme, bilgisayar/contact/subnet/gMSA/FGPP oluşturma ve replikasyon, son oturum, LAPS okuma; sonda `session=current` ile temizlik. `tests/lab/Invoke-GpoTest.ps1`: aynı yöntemle `admcp-e2e-gpo-<saat>` GPO'su üzerinde her GPO tool'unu, silme + aynı GUID'le geri getirmeyi ve `ad_rollback_changes session=current` ile toplu temizliği dener; GPO yalnızca çalışma OU'suna linklenir.
- **CI:** Şimdilik yerelde `dotnet build` + `dotnet test --solution ActiveDirectoryMCP.slnx` (Microsoft.Testing.Platform, `global.json`). GitLab'a taşındıktan sonra GitLab CI (Windows runner): build + birim testler (AD yok), SAST, Dependency Scanning.
- **Çoklu domain:** Child domain ve forest trust senaryoları lab'da test edilir (GC araması, `domain` parametresi, trust bilgisi).

---

## 11. Fazlar

| Faz | İçerik | Bitti sayılma kriteri |
|---|---|---|
| **0 — Repo + lab hazırlığı + spike'lar** | Git deposu ve açık kaynak iskeleti (§12). Lab hazırlığı (§9). Spike'lar: (1) .NET 10 + `ModelContextProtocol` 2.x stdio "hello" tool'u Inspector'da ve Claude Code'da görünüyor; (2) `Microsoft.PowerShell.SDK` 7.6 runspace'inde `ActiveDirectory` ve `GroupPolicy` yükleniyor, `NoLanguage` modu, `Get-ADGroupMember -Recursive` büyük grup/FSP davranışı ve `nTSecurityDescriptor` okuması denendi; (3) self-contained publish → yönetim sunucusunda (.NET yok) çalışıyor, single-file dahil | `docs/spikes.md`'de her spike için sonuç ve go/no-go |
| **1 — Arama/detay çekirdeği** ✅ (2026-11-29) | Solution iskeleti, config, stderr loglama, audit log, executor, DTO eşleme, §7.1 tool'ları, `admcp://config/effective`, birim testler | Yönetim sunucusunda Claude Code'dan tüm §7.1 tool'ları çalışıyor, testler yeşil. **Sonuç:** 15 tool + resource; 41 birim testi yeşil; lab duman testi 22/22 (trust'lı forest ve GC dahil); Claude Code çok-tool'lu soruyu doğru yanıtladı |
| **2 — Edit + rollback** ✅ (2026-11-29) | Edit katmanı (§6.3), değişiklik kaydı, rollback (§6.4), §7.2 tool'ları, `admcp://changes` | Her edit tool'u lab'da uygulanıp `ad_rollback_change` ile geri alınabiliyor; silme + geri yükleme çalışıyor; testler yeşil. **Sonuç:** 13 edit/değişiklik tool'u + `admcp://changes/{changeId}` (yalnızca ReadWrite); 57 birim testi yeşil; lab edit testi 26/26 (trust'lı forest'tan FSP üyeliği, Recycle Bin, korumalı OU, rollback'in rollback'i dahil); duman testi 22/22; Claude Code dryRun → oluştur → değiştir → iki rollback akışını doğru yürüttü |
| **3 — README** ✅ (2026-11-29) | Kaynaktan derleme ve self-contained publish, istemci config örnekleri (Claude Desktop, Claude Code, VS Code, Cursor), konfigürasyon ve tool referansı, verinin LLM sağlayıcısına gittiği notu | Temiz bir makinede README'deki adımlarla kaynaktan derleyip kurulum. **Sonuç:** README kurulum kılavuzu (gereksinimler, derleme, dört istemci, konfigürasyon tablosu, domain/forest, loglar, veri ve prompt injection notu, sorun giderme, güncelleme/kaldırma); `docs/tools.md` sunucunun `tools/list` çıktısından `scripts/Update-ToolReference.ps1` ile üretilir. .NET'siz yönetim sunucusunda README adımları birebir izlendi: `winget` ile SDK 10.0.404, klon, `dotnet publish` (54 sn, 132 MB), birim testleri 57/57, duman testi 22/22, edit testi 26/26, `claude mcp add` → bağlandı ve doğru yanıt, `claude mcp remove`. Claude Desktop, VS Code ve Cursor config'leri resmi dokümanlara göre yazıldı, lab'da denenmedi |
| **4 — GPO yönetimi + toplu rollback** ✅ (2026-11-29) | §2 #20–21, §6.4, §7.4. Önce lab spike'ı: GroupPolicy yazma cmdlet'leri, silinen GPO'nun aynı GUID'le geri gelmesi (2026-11-29: GO) | Her GPO tool'u lab'da uygulanıp geri alınabiliyor (silme dahil, aynı GUID); toplu rollback çok adımlı bir GPO senaryosunu tek çağrıda geri alıyor; testler yeşil; `docs/tools.md` ve README güncel. **Sonuç:** 3 okuma + 9 GPO edit tool'u + `ad_rollback_changes` (toplam 18 read-only, ReadWrite'ta 41 tool); 75 birim testi; lab GPO testi 12/12 (registry ayarı, link/enforce, devralma, güvenlik filtreleme, ad/durum, yedek/geri yükleme, silme → aynı GUID, link ve ayarlarla geri gelme, `session=current` ile 22 değişikliğin tek çağrıda geri alınması); edit 26/26 ve duman 22/22 regresyon; Claude Code GPO oluştur → ayarla → linkle → toplu geri al akışını doğru yürüttü |
| **5 — ACL, nesne oluşturma, okuma eklemeleri** ✅ (2026-11-29) | §2 #22–24, §6.4, §7.5. Önce lab spike'ı (2026-11-29: ACL yazma GO, owner hayır; LAPS modülü PS7 uyumlu; gMSA, FGPP, subnet GO) | Her yeni edit tool'u lab'da uygulanıp geri alınabiliyor; okuma tool'ları lab verisini doğru döndürüyor; testler yeşil; `docs/tools.md` ve README güncel. **Sonuç:** 5 edit + 3 okuma tool'u (21 read-only, ReadWrite'ta 49 tool); kimlik çözümleme artık DN'lerde o DN'den (configuration/schema partition dahil), bulunamayan GUID'lerde configuration partition'ında da arar; 86 birim testi; lab testi 15/15 (yetki devri ekle/kaldır/temizle/devralmayı kapat ve toplu geri alma ile ACL'in birebir eski haline dönmesi, bilgisayar, contact, subnet, gMSA, FGPP, replikasyon, son oturum, LAPS modülü), GPO 12/12, edit 26/26, duman 22/22 regresyon; Claude Code yetki devri → doğrulama → replikasyon özeti → geri alma akışını doğru yürüttü (OU DACL'ı SDDL olarak birebir aynı). Ek (2026-11-29): owner ve SACL düzenleme (`DirectoryEntry`, §2 #4 istisnası), `ad_get_object_acl includeAudit`; 89 birim testi; lab testi 18/18 (owner, SACL ekle/kaldır, DACL+owner+SACL'daki 7 değişikliğin toplu geri alınmasıyla güvenlik tanımlayıcısının birebir dönmesi; LAPS: yönetim sunucusu LAPS istemcisi, `Reset-LapsPassword`, şifre çözme `Success`, geçmiş, çözülen parolayla yerel oturum doğrulaması); Claude Code SACL + owner + toplu geri alma akışını doğru yürüttü |

---

## 12. Açık kaynak ve dağıtım

### 12.1 Repo iskeleti (Faz 0)
- `LICENSE` (Apache-2.0) + `NOTICE`, `README.md`.
- **`SECURITY.md`:** Zafiyet bildirimi gizli kanaldan (GitLab'a taşınınca confidential issue); açık issue ile değil.
- `.gitignore`, `.gitattributes` (ortama özel config, audit çıktıları, lab değerleri), `.editorconfig`, `global.json` (.NET 10 SDK), `Directory.Build.props` (nullable, warnings-as-errors, deterministic build), merkezi paket yönetimi (`Directory.Packages.props`).

### 12.2 Tedarik zinciri
Şimdilik yerel git (`main`). GitLab'a taşındıktan sonra:
- `main` protected branch: merge request zorunlu, pipeline yeşil olmadan merge yok.
- Dependency Scanning (NuGet), SAST, Secret Detection.
- CI imajları ve include edilen şablonlar sabit sürümle pinlenir; job yetkileri en düşük düzeyde.

### 12.3 Sürümler
- **Binary dağıtılmaz, kod imzalama yok** (2026-11-29). `vX.Y.Z` tag'i → GitLab Release: kaynak arşivleri + sürüm notları.
- Kullanıcı README'deki adımla kendisi derler: `dotnet publish -c Release -r win-x64 --self-contained` → klasör (yönetim makinesinde .NET gerekmez; ~130 MB). Single-file önerilmez: içerik açıkta kalır ya da çalışırken `%TEMP%`'e açılır (spike 3).
- CI her commit'te derleyip testleri çalıştırır; ürettiği çıktılar yalnızca doğrulama içindir, yayımlanmaz.
- Website yoktur; doküman README'dir (§2 #1). Tool referansı `docs/tools.md`, elle değil `scripts/Update-ToolReference.ps1` ile üretilir.
- README'deki `git clone <repository URL>` yer tutucusu GitLab'a taşınınca gerçek adresle değiştirilir.

---

## 13. Açık sorular
Şu an açık soru yok.

### Cevaplanan sorular
- Grup üyeleri yöntemi → **A**: `Get-ADGroupMember` kalır; 5000 üstünde anlaşılır hata + `ad_search_objects` ile alternatif filtre bilgisi (§5.2). Değerlendirilen diğerleri: B (`member` + matching-rule-in-chain + `primaryGroupID`), C (A, hata olursa B) (2026-11-29)
- Trust'ı olmayan forest → ayrı kurulum: o forest'ta admin oturumu açılabilen ayrı bir yönetim makinesinde ayrı MCP istemcisi + ActiveDirectoryMCP. Kod değişikliği yok, README'de belgelenir (Faz 3). Trust'lı forest'lar tek kurulumla çalışır (lab'da doğrulandı) (2026-11-29)
- Telif sahibi → forestall.io (NOTICE, `Directory.Build.props`) (2026-11-29)
- Proje adı → ActiveDirectoryMCP; versiyon kontrolü önce yerel git, sonra GitLab (2026-11-29)
- Dil → tool açıklamaları ve çıktılar tamamen İngilizce; README İngilizce (§2 #19)
- Açık kaynak → Apache-2.0 (§2 #9)
- Lab → mevcut lab; AD CS yok, çoklu domain/forest var (§9)
- Geliştirme makinesi → T3; .NET 10 SDK (10.0.403) kurulu. Lab yönetim makinesi ayrı, ActiveDirectoryMCP'ye ayrılmış sunucu (§9)
- Kod imzalama → yok; yalnızca kaynak kod dağıtılır (§2 #10, §12.3)
- Parola sıfırlama teslimi → parola tool sonucunda döner (§6.5)
- Website → yok; doküman README (§2 #1)
- MCP'nin rolü, okuma kısıtı, edit akışı, silme, kapsam, rollback → §2 #13–18 (2026-11-29)
