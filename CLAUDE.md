# ActiveDirectoryMCP — Proje bağlamı (Claude için)

Bu dosya, projede çalışan Claude oturumlarının bağlamı kaybetmemesi için tutulur. Mimari ve kararların tamamı **[PLAN.md](PLAN.md)** içindedir; bu dosya kısa özet ve çalışma kurallarıdır.

## Çalışma şekli
- Kullanıcı Türkçe yazar: Türkçe yanıt ver (teknik terimler, kod ve cmdlet adları İngilizce kalabilir).
- Önemli tasarım kararlarında önce seçenekleri artı/eksi ve bir öneriyle sun, kullanıcının seçimini bekle, sonra kodla.
- Mümkün olduğunca hazır ve olgun teknolojileri kullan (resmi SDK'lar, Microsoft destekli bileşenler). Özel kod gerekiyorsa bunu açıkça belirt.
- **PLAN.md tek doğruluk kaynağıdır.** Bir karar değişirse önce PLAN.md'yi güncelle.

## Mevcut durum (2026-11-29)
- Planlama: PLAN.md v0.12 (2026-11-29; MCP karar vermez, kapsam yalnızca MCP + rollback, yalnızca kaynak kod dağıtımı; DNS ve AD CS kapsamda). Yerel git deposu (`main`); GitLab'a daha sonra taşınacak.
- Geliştirme **T3 makinesinde** yapılır (derleme + birim test). T3 domain üyesi değil, lab ağına doğrudan yolu yok.
- Lab'da ActiveDirectoryMCP'ye ayrılmış, iki ağa bağlı bir **yönetim sunucusu** var (domain üyesi, RSAT, Node, Git, Claude Code). T3'ten WinRM run-as uç noktası ve RDP ile doğrudan erişilir; entegrasyon ve uçtan uca testler orada koşar (PLAN §9). Lab'a özgü ad/IP/erişim ayrıntıları repoda değil, yerel notlardadır.
- Faz 0 tamamlandı: spike 1–3 GO ([docs/spikes.md](docs/spikes.md)), lab seed'i (`tests/lab/Seed-Lab.ps1`).
- Faz 1 tamamlandı (2026-11-29): `src/` altında Core / PowerShell / Server, 15 read-only tool + `admcp://config/effective`, 41 birim testi, lab duman testi 22/22, Claude Code uçtan uca.
- Faz 2 tamamlandı (2026-11-29): `Server/Edit/EditEngine.cs` (önceki hal → dryRun/uygula → sonraki hal → `Core/Changes/ChangeStore` kaydı; rollback ters işlemi aynı metotlardan geçirir), `Tools/EditTools.cs` (11 edit tool'u), `Tools/ChangeTools.cs` (`ad_rollback_change`, `ad_list_changes`, `admcp://changes/{changeId}`); hepsi yalnızca ReadWrite modda kayıtlı. 57 birim testi, lab edit testi 26/26 (`tests/lab/Invoke-EditTest.ps1`), Claude Code uçtan uca.
- Faz 3 tamamlandı (2026-11-29): README kurulum kılavuzu + `docs/tools.md` (üretilen tool referansı); temiz yönetim sunucusunda README adımlarıyla kurulum doğrulandı. PLAN §11'deki ilk üç faz bitti.
- Faz 4 tamamlandı (2026-11-29): GPO yönetimi (`Edit/EditEngine.Gpo.cs`, `Tools/GpoEditTools.cs`, okuma `Tools/GpoTools.cs` + `Tools/GpoLookup.cs`) ve toplu rollback (`Edit/EditEngine.Batch.cs`, `ad_rollback_changes`). 75 birim testi, lab GPO testi 12/12 (`tests/lab/Invoke-GpoTest.ps1`), Claude Code uçtan uca.
- Faz 5 tamamlandı (2026-11-29): ACL düzenleme (`Core/Security/AclEditor.cs`, `Edit/EditEngine.Acl.cs`, `Tools/SecurityEditTools.cs`), oluşturma tool'ları (`Tools/EditTools.cs`: object, computer, gMSA, FGPP), okuma (`Tools/StatusTools.cs`: replikasyon, son oturum, LAPS). Ek: owner ve SACL düzenleme (`Edit/SecurityDescriptorAccess.cs`), LAPS şifre çözme lab'da doğrulandı. 89 birim testi, lab testi 18/18 (`tests/lab/Invoke-AdminTasksTest.ps1 -LapsComputer ...`), Claude Code uçtan uca.
- Faz 6 tamamlandı (2026-11-29): AD'ye entegre DNS, DnsServer modülüyle (`Core/Dns/DnsRecordValue.cs`, `Core/Dns/DnsNames.cs`, `Edit/EditEngine.Dns.cs`, okuma `Tools/DnsTools.cs`, edit `Tools/DnsEditTools.cs`): 3 okuma + 5 edit tool'u (24 read-only, ReadWrite'ta 57 tool). 109 birim testi, lab DNS testi 10/10 (`tests/lab/Invoke-DnsTest.ps1`), diğer lab testleri regresyonda yeşil, Claude Code uçtan uca. PLAN v0.10.
- Lab'a Enterprise Root CA kuruldu (2026-11-29, ayrı VM; ayrıntılar yerel notlarda).
- Faz 7 AD CS adım A tamamlandı (2026-11-29): `Core/Pki/CertificateTemplates.cs` (yollar, bayrak adları, süre kodlaması, EKU adları, şablon hakları), okuma `Tools/PkiTools.cs`, edit `Tools/PkiEditTools.cs`, kopya motoru `Edit/EditEngine.Pki.cs`: 3 okuma + 3 edit tool'u (27 read-only, ReadWrite'ta 63 tool). Toplu/tekli rollback artık geri alınmış rollback zincirini hesaba katar (`EditEngine.IsRolledBack`). 119 birim testi, lab AD CS testi 12/12 (`tests/lab/Invoke-AdcsTest.ps1`), diğer lab testleri yeşil, Claude Code uçtan uca. PLAN v0.11.
- Faz 8 AD CS adım B tamamlandı (2026-11-29): CA'nın kendisi, Windows `certadm` COM'u ile (`Core/Pki/CaNames.cs` + `ICaAdministration`, uygulama `Edit/CaAdministration.cs`, motor `Edit/EditEngine.Ca.cs`, okuma `Tools/CaTools.cs`, edit `Tools/CaEditTools.cs`): 3 okuma + 7 edit tool'u (30 read-only, ReadWrite'ta 73 tool). Kullanıcı kararları: dürüst rollback (yalnızca askı geri alınır), ayrı restart tool'u, CA izinleri okuma + düzenleme. 127 birim testi, lab CA testi 14/14 (`tests/lab/Invoke-CaTest.ps1`), diğer lab testleri yeşil, Claude Code uçtan uca. PLAN v0.12.
- Sıradaki: kullanıcının kararı (lab CA VM'inin lisansı, yerel notlarda; ad çakışması ve GitLab, §12).

## Özet kararlar (detay: PLAN.md §2)
- Ürün **yalnızca bir yerel stdio MCP sunucusu**: arama/detay + edit + rollback. Website, CLI modları, export, raporlar, güvenlik kontrolleri yok.
- **MCP karar vermez:** Tier-0 koruması, OU kapsamı, attribute allow/deny listeleri, risk puanı yok. Kullanan zaten admin; yetkiyi AD ACL'leri belirler, analiz kullanıcının AI'ında. Okuma kısıtı yok (parola/LAPS dahil).
- Edit: tek adım + `dryRun`, önceki/sonraki değerler sonuçta ve değişiklik kaydında; `ad_rollback_change` ile geri alma. Silme + Recycle Bin'den geri yükleme dahil.
- On-prem AD; tek kurum; birden fazla domain/forest profili.
- **C# / .NET 10 LTS + resmi MCP C# SDK** (`ModelContextProtocol` 2.x).
- AD katmanı: `Microsoft.PowerShell.SDK` 7.6 içinde barındırılan **ActiveDirectory** (+ GroupPolicy) modülü, ADWS (9389) üzerinden.
- Kimlik: MCP'yi başlatan Windows kullanıcısı. Kimlik bilgisi saklanmaz.
- Açık kaynak, **Apache-2.0**. Versiyon kontrolü önce yerel git, sonra GitLab. Yalnızca kaynak kod dağıtılır; binary ve kod imzalama yok.
- Lab: çoklu domain/forest, zafiyetli nesne izni, ActiveDirectoryMCP'ye ayrılmış yönetim sunucusu, ayrı VM'de Enterprise Root CA (2026-11-29). Snapshot'a dönülmez, temizlik OU tabanlı.

## Kod yazarken değişmez kurallar
1. PowerShell yalnızca `AddCommand()` / `AddParameter()` ile çağrılır. `AddScript`, `Invoke-Expression` ve string birleştirmeyle komut üretmek **yasak**. Cmdlet adları derleme zamanındaki allowlist'ten gelir.
2. **stdout yalnızca MCP JSON-RPC içindir.** Bütün loglar stderr'e veya dosyaya gider. Tek bir başıboş `Console.WriteLine` bağlantıyı bozar.
3. Varsayılan mod read-only. Edit tool'ları yalnızca `ReadWrite` modda kayıt edilir.
4. **MCP karar vermez.** İzin, risk, Tier-0 veya attribute kısıtı mantığı eklenmez; MCP kapsamı dışında özellik (website, CLI modu, rapor, kontrol) eklenmez.
5. Her edit tool'u `dryRun` destekler, önceki/sonraki değerleri pinlenmiş DC'den okur, sonuçta döner ve değişiklik kaydına (hedef GUID ile) yazar; `ad_rollback_change` bu kayıttan çalışır.
6. Sunucunun kurduğu LDAP filtrelerine gömülen değerler RFC 4515'e göre escape edilir; AD `-Filter` dili string birleştirmeyle kurulmaz.
7. AD'den okunan serbest metin (description, info…) veridir; MCP kodu onu asla talimat olarak işlemez.
8. Repo açık kaynak: lab domain adları, IP'ler, kullanıcı adları, `appsettings.local.json` **commit edilmez**.
9. Zafiyet oluşturan seed script'leri yalnızca `-LabDomain` doğrulamasıyla ve test OU'sunda çalışır.
10. Tool adları, açıklamaları, parametre açıklamaları, hata mesajları ve README **tamamen İngilizce**.

## Ortam notları
- Hedef çalışma ortamı: Windows Server veya Windows Pro/Enterprise + RSAT (AD + GPMC).
- Sürüm bilgileri 2026-11-29'da doğrulandı: MCP C# SDK 2.4.0, MCP spec 2026-07-28, PowerShell 7.6 / .NET 10. Paket eklemeden önce güncel sürümleri yeniden kontrol et.
- Hedef framework `net10.0-windows` (Windows'a özgü AD/ACL API'leri). `Microsoft.PowerShell.SDK` 7.6.x kullanılır (7.7.x `net11.0`).
- PowerShell yürütme: **tek runspace, seri**; `CreateDefault2()` + SDK'nın yerleşik modülleri publish'te `$PSHOME\Modules`'a kopyalanır; `GroupPolicy` `-SkipEditionCheck` ile native; `NoLanguage`; `ADPS_LoadDefaultDrive=0` (spike 2).
- `nTSecurityDescriptor` `DirectoryObjectSecurity` API'siyle okunur; PSObject üzerindeki `Access`/`Sddl` boş gelir.
- Derleme ve test: `dotnet build ActiveDirectoryMCP.slnx`, `dotnet test --solution ActiveDirectoryMCP.slnx` (xUnit v3 + Microsoft.Testing.Platform; `global.json` `test.runner`). Lab testi: sunucuyu `dotnet publish -c Release -r win-x64 --self-contained` ile yayınla, yönetim sunucusuna kopyala, `tests/lab/Invoke-SmokeTest.ps1` çalıştır.
- Edit tool'larında hedef her zaman önce GUID'e çözülür; motor yalnızca GUID ile çalışır (araya giren taşıma/yeniden adlandırma rollback'i bozmaz). Rollback snapshot'ları `AdCommand.Typed()` ile okunur (tarih/binary/güvenlik tanımlayıcısı tipini korur).
- Lab edit testi: `Invoke-EditTest.ps1 -ServerExe ... -LabDomain ... -TrustedDomain ...` yönetim sunucusunda; test OU'sunun altında `admcp-e2e-ou-<saat>` açar ve sonunda rollback'lerle kaldırır.
- Bir tool'un adı, açıklaması veya parametreleri değişince `dotnet build` sonrası `scripts/Update-ToolReference.ps1` çalıştırılıp `docs/tools.md` commit'lenir; README'deki tool tabloları elle güncellenir. Script'ler ortak stdio istemcisini kullanır: `scripts/McpStdioClient.ps1`.
- GroupPolicy: GPO adı, durumu (gPC `flags`), linkler (`gPLink`) ve devralma engelleme (`gPOptions`) attribute değişikliği olarak kaydedilir ve öyle geri alınır; ayar, izin ve geri yükleme öncesi `Backup-GPO` (`<Changes:Path>\gpo-backups`). `Get-GPRegistryValue -ValueName` tek string ister (dizi değil). Runspace'te `$ConfirmPreference = None` (etkileşimli host yok). Converter iki seviye iç içe nesneyi kayda çevirir (`Get-GPInheritance` linkleri). Nullable enum parametrelerin şemasında `null` enum'dan çıkarılır (`SchemaPortability`).
- Güvenlik tanımlayıcısı yazımı ve SACL okuması **tek LDAP istisnası**: `ISecurityDescriptorAccess` → `DirectorySecurityAccess` (`DirectoryEntry`, `<GUID=…>`, `SecurityMasks` yalnızca değişen bölümler); AD modülü yalnızca DACL yazar, AD PSDrive kaçışlı DN'de bozulur. Doğrulamada yazılan DC'den oku (başka DC'de replikasyon gecikmesi yanıltır). DACL `CommonSecurityDescriptor` ile düzenlenir, korumada devralınan ACE'ler açık kopyalara çevrilir (AD işaretli olanları atar). Kimlik çözümleme DN'de base search, GUID'de configuration partition'ı yedek olarak kullanır. `Get-ADReplicationFailure`'da `-EnumerationServer` yok. LAPS modülü `Core` uyumlu, normal `Import-Module` ile; modül yükleme `AdCmdlets.RequiredModule`.
- Lab GPO testi: `Invoke-GpoTest.ps1 -ServerExe ... -LabDomain ...` (script'ler `..\..\scripts\McpStdioClient.ps1`'i kullanır: repo düzeninde kopyalanmalı).
- DNS: DnsServer bir CDXML modülü; `NoLanguage` oturumuna yüklenemediği için **yalnızca onun `Import-Module`'ü** sırasında runspace geçici olarak `FullLanguage`'a alınır (`EnsureModuleAsync`, PLAN §5.1). Normal PowerShell'deki spike'lar bunu göstermez: DNS (ve olası diğer CDXML) davranışını sunucunun kendi runspace'inde dene. `Get-DnsServerResourceRecord -Name x` yaprak alt düğümlerin kayıtlarını da döndürür; düğümün kendi kayıtları `HostName == x` (`DnsNames.IsNode`). Eksik zone/ad `ObjectNotFound` kategorisiyle gelir; `Classify` DNS cmdlet'lerinde kategoriye bakar. CDXML fonksiyonları çağıranın `$ErrorActionPreference`'ını görmez (spike'larda `-ErrorAction Stop` açıkça ver). Kayıt silme `-InputObject` ile (`InvokeForEachAsync`). Kayıt rollback'i **delta tabanlı** (eklenenleri sil, silinenleri eski TTL'le geri ekle); zone silme rollback'i `Restore-ADObject -NewName <zone>` + düğümler + `Add-DnsServerPrimaryZone`. Converter `IPAddress`'i metne çevirir. Lab DNS testi: `Invoke-DnsTest.ps1 -ServerExe ... -LabDomain ...` (domain zone'unda yalnızca `admcp-e2e-<saat>` adları, geçici zone'lar, `198.18.2xx.0/24` ters zone).
- PowerShell 5.1 script'lerinde `Data` ayrılmış anahtar kelimedir (data section): fonksiyon adı olarak kullanılamaz.
- AD CS (adım A): her şey Configuration NC'de (`PkiPaths.Configuration(forest)`); okumalar `Typed()` (bayt dizileri, SD ikili). Süreler 8 bayt LE negatif 100 ns. Kopya, konsol gibi CN=OID'de `msPKI-Enterprise-Oid` (`flags=1`) + şablon açar; yeni şablon şemanın varsayılan DACL'ını alır (Enroll yok). Yayın = CA nesnesinin `certificateTemplates`'i; CA kendi DC'sinden ~15 sn'de görür. Silinmiş Configuration NC nesneleri için `-IncludeDeletedObjects` aramasında `SearchBase` = Configuration NC (varsayılan domain NC'de bulunmaz). Kayıt izni `ad_set_object_acl` + `Certificate-Enrollment`. Lab AD CS testi: `Invoke-AdcsTest.ps1 -ServerExe ... -LabDomain ...` (Enterprise Admin; yalnızca `admcp-e2e-tmpl-<saat>` kopyası değişir).
- AD CS (adım B): CA'ya `certadm.dll` (Windows ile gelir) late-bound COM ile, DCOM/RPC; ikinci istisna (PLAN §2 #4). .NET'in COM bağlayıcısı HRESULT'ları eşlenmiş .NET istisnalarına çevirir (0x80070002 → `FileNotFoundException`): yakalama `HResult`'a göre (`CaAdministration.Map`); olmayan yapılandırma değeri null okunur. `PublishCRLs`/`RevokeCertificate`'e tarih olarak sıfır ver (sıfır olmayan tarih CRL'nin `NextUpdate`'i olur). Askıdan çıkarma nedeni `-1` (MAXDWORD); kalıcı iptalden sonra CA reddeder. `SetConfigEntry` null ile değeri siler. CA izinleri `Security` yapılandırma değerinde (CA_ACCESS: 0x1 ManageCA, 0x2 ManageCertificates, 0x4 Auditor, 0x8 Operator, 0x100 Read, 0x200 Enroll); ayarlar ve izinler CertSvc yeniden başlayınca etkinleşir. Restart CIM `Win32_Service` (`Get-CimInstance`/`Invoke-CimMethod`, modül `CimCmdlets`) ile; Running'den sonra CA DCOM'a birkaç saniye geç yanıt verir. `certreq` ile test isteğinde şablonu INF'e değil `-attrib "CertificateTemplate:x"`'e yaz (INF'teki şablon istemcinin önbelleğinde aranır). Makine deposundaki anahtar `Remove-Item -Path <PSPath> -DeleteKey` ile silinir. Lab CA testi: `Invoke-CaTest.ps1 -ServerExe ... -LabDomain ...` (lab CA'sını değiştirir ve geri getirir; patlarsa `finally` oturumu geri alıp CertSvc'yi yeniden başlatır).
- Birim testlerinde SDDL'de domain'e göreli kısaltmalar (`DA`, `DU`, `EA`) kullanma: T3 domain üyesi değil; açık SID yaz.
- Tool sonuç tipleri null alanlarıyla serileştirilir (`DefaultIgnoreCondition = Never`) ve `tools/list` şemaları `SchemaPortability` ile sadeleştirilir; yeni tool'lar da `WithTools<T>(toolJson)` ile eklenmeli.
- Inspector CLI her çağrıda yeni sunucu süreci başlatır: cursor gibi süreç içi durum Inspector testlerinde ikinci çağrıya taşınmaz.
- Lab makinelerinde yalnızca Windows PowerShell 5.1 var (.NET runtime ve pwsh yok): ActiveDirectoryMCP paketi self-contained olmalı.
- T3'te sistem `node` v14; MCP Inspector için Node 22+ gerekir (`C:\Program Files\nodejs22` PATH'in başına eklenerek; Inspector 2.15.0 CLI ile test edildi).

## Açık sorular
PLAN.md §13.
