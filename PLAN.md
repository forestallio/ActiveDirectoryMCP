# ActiveDirectoryMCP — Mimari ve Geliştirme Planı

> Durum: **v0.19** (2026-11-29). v0.18'den farkı: GPP Local Users and Groups ve Services (B3a; B3b–d ertelendi; §2 #30, §11 Faz 14). v0.18: v0.17'den farkı: Advanced Audit Policy kapsamda (B2; §2 #30, §11 Faz 13). v0.17: v0.16'dan farkı: GPP Registry kendi `Registry.xml` yazıcımızla (§2 #30, §13, §11 Faz 12). v0.16: v0.15'ten farkı: GPO güvenlik ayarları ve GPP Registry kapsamda (B1; §2 #4 üçüncü istisna, #20, #28, #30, §11 Faz 11). v0.15: v0.14'ten farkı: bütün GPO ayarları için şablon ve hazırlık GPO'su yolu (`Copy-GPO`, `Import-GPO`; §2 #29, §6.4, §7.4, §11 Faz 10). v0.14: v0.13'ten farkı: tool grupları yok, DC olay günlüğü şimdilik yok, GPO güvenlik ayarları kapsam dışı kalır; bütün GPO ayarları için arayüz açık soru (§2 #28, §13). v0.13: v0.12'den farkı: kod ve güvenlik incelemesi kararları (§2 #27, §5.1, §11 Faz 9). v0.12: v0.11'den farkı: AD CS adım B (Faz 8) kararları, tool listesi ve uygulaması (§2 #4 ikinci istisna, #26, §6.4, §7.8, §11 Faz 8). v0.11: v0.10'dan farkı: Faz 7 AD CS adım A tamamlandı (§7.7, §6.4); toplu ve tekli rollback, geri alınmış bir rollback'in hedefini yeniden yürürlükte sayar (§6.4). v0.10: Faz 6 (DNS) tamamlandı; v0.9'dan farkı: Faz 6 (DNS) tamamlandı; kayıt rollback'i delta tabanlı (§6.4, §7.6), DnsServer modülünün içe aktarılması için `NoLanguage` istisnası (§5.1), lab CA'sı kuruldu (§9). v0.9: DNS ve AD CS kapsama alındı (§2 #25–26), lab'a Enterprise Root CA (§9), §7.6–7.7, §11 Faz 6–7. v0.8'den farkı: DNS ve AD CS kapsama alındı (§2 #25–26), lab'a Enterprise Root CA (§9), §7.6–7.7, §11 Faz 6–7. v0.8: owner ve SACL düzenleme kapsama alındı, güvenlik tanımlayıcısı yazımı `System.DirectoryServices` ile (§2 #4, #22, §6.4, §7.5); LAPS lab testi (§9). v0.7: Faz 5 kararı: ACL düzenleme, nesne oluşturma, okuma eklemeleri (§2 #22–24, §6.4, §7.5, §11). v0.6: Faz 4 kararı: GPO yönetimi + toplu rollback (§2 #20–21, §6.4, §7.4, §11). v0.5: Faz 3 tamamlandı (README kurulum kılavuzu, üretilen tool referansı `docs/tools.md`, §11, §12.3). v0.4: Faz 2 uygulandı; edit/rollback ayrıntıları uygulamaya göre güncellendi (§6.4, §6.6, §7.2, §11). v0.3: MCP karar vermeyen bir veri/edit katmanına indirildi (§2 #13–19); kapsam yalnızca MCP sunucusu + rollback; dağıtım yalnızca kaynak kod (§12).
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
| 4 | AD katmanı | **PowerShell ActiveDirectory modülü** (+ GroupPolicy, LAPS), ADWS (9389) üzerinden. **Tek istisna** (2026-11-29): güvenlik tanımlayıcısı (owner, DACL, SACL) yazımı ve SACL okuması .NET `System.DirectoryServices.DirectoryEntry` ile, LDAP üzerinden (Kerberos, imzalı ve şifreli), nesneye `<GUID=…>` ile bağlanarak ve yalnızca değişen bölümleri SD flags (`SecurityMasks`) ile yazarak | Hazır, Microsoft destekli; LDAP signing/channel binding dertleri yok. İstisnanın gerekçesi (lab spike 2026-11-29): `Set-ADObject` yalnızca DACL'ı yazıyor; AD PSDrive + `Set-Acl` owner/SACL'ı yazıyor ama kaçışlı DN'lerde ("bad syntax") ve joker karakterlerde başarısız; `DirectoryEntry` üçünü de her nesnede doğru yazdı. **İkinci istisna** (AD CS adım B, 2026-11-29): CA'nın kendisi (sertifika veritabanı, CA ayarları, CA izinleri) Windows'un `certadm.dll` COM API'siyle (`CertificateAuthority.View` / `.Admin`, DCOM/RPC ile CA'ya) okunur ve değiştirilir; Microsoft'un CA için PowerShell modülü bu işleri kapsamıyor (`ADCSAdministration` yalnızca şablon/AIA/CDP ve yalnızca CA'nın kendisinde). certutil ve CA konsolu da aynı API'yi kullanır. **Üçüncü istisna** (GPO güvenlik ayarları, #30, 2026-11-29): `GptTmpl.inf` pinlenmiş DC'nin SYSVOL'üne SMB ile yazılır, GPO sürümü ve CSE kaydı Windows'un `gpedit.dll` `IGroupPolicyObject` COM arayüzüyle (`OpenDSGPO` + `Save`, STA thread) yapılır; GroupPolicy modülünde bunlar için cmdlet yok |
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
| 20 | GPO yönetimi (Faz 4, 2026-11-29) | Yalnızca **GroupPolicy modülünün resmi cmdlet'leriyle**: GPO oluşturma/silme/ad/durum, link (etkin/enforced/sıra), devralma engelleme, izin ve güvenlik filtreleme, **registry tabanlı** ayarlar (Administrative Templates), yedek/geri yükleme; hepsi rollback'li. Güvenlik ayarları (`GptTmpl.inf`: kullanıcı hakları, restricted groups, güvenlik seçenekleri), audit policy, script'ler, GPP (registry dahil), yazılım dağıtımı, WMI filtreleri ve site linkleri **kapsam dışı** (güvenlik ayarları ve GPP Registry 2026-11-29'da #30 ile kapsama alındı; bütün ayarların GPO'lar arasında taşınması #29) | Bunlar için cmdlet yok; SYSVOL dosyalarını elle düzenlemek özel ve hataya açık kod olurdu. Piyasada rollback'li GPO yazan MCP yok (araştırma 2026-11-29) |
| 21 | Toplu rollback (Faz 4, 2026-11-29) | `ad_rollback_changes`: seçilen değişiklikleri (liste, zaman, ya da bu sunucu oturumu) en yeniden eskiye geri alır | Çok adımlı işler (GPO oluştur + ayarla + linkle) tek seferde geri alınabilsin |
| 22 | ACL düzenleme (Faz 5, 2026-11-29; owner ve SACL eklendi) | `ad_set_object_acl`: DACL'a ACE ekleme / tam eşleşen ACE'yi kaldırma, bir trustee'nin tüm açık ACE'lerini kaldırma, devralmayı kapatma (devralınanları açık kopyalara çevirerek veya atarak) / açma; **owner değiştirme**; **SACL'a denetim girdisi ekleme / tam eşleşeni kaldırma / bir trustee'nin tüm açık denetim girdilerini kaldırma**. ACE'ler .NET `CommonSecurityDescriptor` ile kanonik sırada düzenlenir; yazım §2 #4'teki istisna ile, yalnızca değişen bölümler. SACL okuma/yazma çağıranın DC'de `SeSecurityPrivilege` sahibi olmasını gerektirir (AD kararı). `ad_get_object_acl` `includeAudit` ile SACL'ı da döner. SACL devralma koruması ve primary group kapsam dışı | Yetki devri ve denetim ayarı adminin günlük işi; rollback değişen bölümleri önceki haline yazarak kesin |
| 23 | Nesne oluşturma (Faz 5, 2026-11-29) | `ad_create_object` (herhangi bir sınıf, `New-ADObject`; contact, subnet gibi configuration NC nesneleri dahil), `ad_create_computer` (`New-ADComputer`), `ad_create_service_account` (gMSA, `New-ADServiceAccount`; KDS kök anahtarı gerekir), `ad_create_password_policy` (FGPP, `New-ADFineGrainedPasswordPolicy`, uygulanacak gruplar/kullanıcılar dahil) | Resmi cmdlet'ler; rollback mevcut "oluşturma → silme" yolundan |
| 24 | Okuma eklemeleri (Faz 5, 2026-11-29) | `ad_get_replication_status` (`Get-ADReplicationPartnerMetadata`, `Get-ADReplicationFailure`, domain kapsamı), `ad_get_last_logon` (her DC'den replikasyon olmayan `lastLogon`, `badPwdCount`, `badPasswordTime`), `ad_get_laps_password` (`Get-LapsADPassword -AsPlainText`: Windows LAPS şifreli ve düz metin, eski Microsoft LAPS; LAPS modülü Windows'ta yerleşik ve PS7 uyumlu) | Veri döner, yorum yok (§2 #13–14). Şifreli LAPS çözme lab'da yönetim sunucusu LAPS istemcisi yapılarak doğrulandı (§9) |
| 25 | DNS (Faz 6, 2026-11-29) | AD'ye entegre DNS: **DnsServer modülü** ile (resmi, PS7 uyumlu; DNS sunucusuna CIM/WinRM ile konuşur, yeni ağ gereksinimi: DNS sunucusu olan DC'lere 5985/5986). Okuma: zone'lar, kayıtlar, değere (IP/ad) göre zone'lar arası arama. Düzenleme: A, AAAA, CNAME, PTR, MX, SRV, TXT kayıt ekleme / silme / değiştirme; zone oluşturma (ters zone dahil) ve **zone silme**; hepsi `dryRun` ve rollback'li. Sunucu ayarları (yönlendirici, scavenging) kapsam dışı. Uygulama (lab spike'ları 2026-11-29): kayıt silme `Remove-DnsServerResourceRecord -InputObject` ile (MX/SRV'de `-RecordData` eşleşmiyor); rollback değişikliğin kendi farkını geri alır; silinen zone Recycle Bin'den özgün adıyla (`Restore-ADObject -NewName`) ve kayıt düğümleriyle döner, `Add-DnsServerPrimaryZone` mevcut nesneyi yükler (aynı GUID, zaman damgaları, izinler) | Kullanıcı kararı (2026-11-29). LDAP `dnsNode` yazımı reddedildi: ikili kayıt biçimi özel kod, DNS sunucusu değişikliği yoklamayla geç görür |
| 26 | AD CS (Faz 7, 2026-11-29) | **Adım A (önce): AD tarafı** — CA'lar (Enrollment Services), sertifika şablonları (bayraklar, EKU'lar, kayıt izinleri çözümlenmiş), NTAuth; şablon yayınlama/geri çekme, şablon ayarları, şablon kopyalama (yeni OID); AD Web Services + mevcut rollback motoru. **Adım B (sonra): CA tarafı** — verilmiş/bekleyen sertifikalar, iptal, onay/red, CRL, CA bayrakları (Microsoft `certadm` COM API). Zafiyet (ESC) tespiti kapsam dışı: veri döner, değerlendirme kullanıcının AI'ında. Adım B kararları (2026-11-29): **dürüst rollback** — yalnızca Certificate Hold iptali geri alınabilir (askıdan çıkarma; tersi yeniden askıya alma), diğer iptal nedenleri, onay, red ve CRL yayını kaydedilir ama geri alınamaz işaretlenir; CA ayarı ve CA izni değişikliği önceki değer yazılarak geri alınır. **Ayrı restart tool'u** (`ad_restart_ca_service`): ayarlar ve izinler CertSvc yeniden başlayınca etkinleşir. **CA izinleri** okuma + düzenleme | Kullanıcı kararı (2026-11-29) |
| 27 | Kod ve güvenlik incelemesi (2026-11-29) | Dört bağımsız inceleme (enjeksiyon/güven sınırları, edit motoru ve rollback, GPO+DNS, AD CS); bulgular doğrulanıp düzeltildi (§11 Faz 9). Kararlar: **(A)** `domain` ve `dnsServer` yalnızca bilinen hedeflere gider: yapılandırılmış profiller, varsayılan domain'in forest'ındaki domain'ler ve trust hedefleri (forest trust'ında hedef forest'ın alt domain'leri); `dnsServer` çözülen domain'in bir DC'si olmalı. Böylece bir tool girdisi yöneticinin kimliğini rastgele bir sunucuya doğrulatamaz (NTLM sızıntısı). **(B)** `ad_restore_gpo` herhangi bir yoldaki yedeği okuyabilir; kullanıcı zaten admin, kısıt yok. **(C)** Gerçek zaman aşımı: süre dolunca takılan PowerShell oturumu ya da COM çağrısı bırakılır, yenisi açılır; yarıda kalan bir edit kayda "sonuç belirsiz" olarak yazılır | Kullanıcı kararı (2026-11-29) |
| 28 | Tool grupları, DC olay günlüğü, GPO güvenlik ayarları (2026-11-29) | **Tool grupları yok:** bütün tool'lar moda göre kayıtlı kalır (ReadWrite'ta 73 tool, `tools/list` ~44 bin token; ReadOnly'de 30 tool, ~13 bin). Claude Code büyük tool listelerini ertelenmiş yükler; Cursor'un uzun süredir 40 olan toplam tool sınırı README'nin sorun giderme bölümünde. **DC olay günlüğü** şimdilik yok. **GPO güvenlik ayarları** (`GptTmpl.inf`) #20'deki gibi kapsam dışı kalır (aynı gün değişti: #30 ile kapsama alındı). Bütün GPO ayarlarını yapılandırabilecek genel bir arayüz araştırılıyor (§13) | Kullanıcı kararı (2026-11-29). Değerlendirilen gruplama seçenekleri: yapılandırmayla sabit gruplar (GitHub MCP sunucusunun `GITHUB_TOOLSETS`'i gibi), çalışırken açılan gruplar |
| 29 | Bütün GPO ayarları: şablon ve hazırlık GPO'su yolu (2026-11-29) | AGPM'in modeli resmi GroupPolicy cmdlet'leriyle: `ad_copy_gpo` (`Copy-GPO`; hazırlık kopyası, domain'ler arası da), `ad_import_gpo_settings` (`Import-GPO`; bir yedeğin bütün ayarlarını, CSE fark etmeksizin, hedef GPO'ya aktarır), `ad_list_gpo_backups` (bir yedek klasöründeki yedekler, `bkupInfo.xml`'den). AI yeni bir güvenlik ya da Preferences ayarı yazmaz; hazırlanmış ayar setlerini (hazırlık GPO'su, yöneticinin şablonu, Microsoft Security Baseline yedekleri) taşır; tek tek ayar yazmak yalnızca registry tabanlı ayarlarda (#20). İçe aktarmadan önce hedefin yedeği alınır, rollback o yedekten `Restore-GPO` (§6.4) | Kullanıcı kararı (2026-11-29, seçenek A). Değerlendirilenler: AGPM'in kendisi (MDOP desteği 2026-04-14'te bitti; ayarlar yine GUI editörde), `IGroupPolicyObject` + ayar dosyası yazıcıları (alan başına özel kod), ticari araçlar. Lab spike'ı (2026-11-29, GO): `Import-GPO` hedefin bütün ayarlarını değiştirir (Administrative Templates ve Preferences dahil), GPO durumunu ve açıklamasını da; adı, GUID'i, linkleri ve izinleri korur; öncesindeki yedekten `Restore-GPO` ayarları, güvenliği, linkleri ve durumu birebir geri getirdi. `Copy-GPO` link kopyalamaz, izinleri yalnızca `-CopyAcl` ile kopyalar; child domain'e kopya ve içe aktarma çalışır |
| 30 | GPO güvenlik ayarları ve GPP Registry (B1, 2026-11-29) | **Güvenlik ayarları tek tek** (`GptTmpl.inf`, MS-GPSB): kullanıcı hakları (`[Privilege Rights]`), restricted groups (`[Group Membership]`), security options (`[Registry Values]`), hesap politikaları (`[System Access]`). Dosya pinlenmiş DC'nin SYSVOL'üne yazılır; sürüm artışı ve CSE kaydı `IGroupPolicyObject.Save` ile (#4 üçüncü istisna). Önce `Backup-GPO`; kayıtta değişen girdilerin önceki/sonraki değeri; rollback önceki girdileri yazar (registry ayarları gibi delta). Kimlikler SID'e çözülür (`*S-1-…`). Restricted group'un iki satırı (`__Members`, `__Memberof`) her zaman birlikte yazılır; yeni bir grup için iki liste de açıkça istenir. **GPP Registry** resmi `Get/Set/Remove-GPPrefRegistryValue` ile planlandı; cmdlet string değerleri bozuk yazdığı için kullanıcı kararıyla (2026-11-29, §13 seçenek 1) `Registry.xml` (MS-GPPREF) güvenlik ayarlarıyla aynı altyapıyla okunup yazılır: dosya pinlenmiş DC'nin SYSVOL'ünde, sürüm ve CSE kaydı (`{B087BE9D-ED37-454F-AF9C-04291E351182}{BEE07A6A-EC9F-4659-B8C9-0B1937907C83}`) `IGroupPolicyObject.Save` ile; değiştirilen değerin öğeleri yerinde güncellenir, dosyadaki öteki öğeler (koleksiyonlar, hedefleme, sıra) korunur; rollback dosyanın önceki halini yazar ve dosya o değişiklikten sonra değiştiyse durur. **Advanced Audit Policy** (B2, kullanıcı kararı 2026-11-29): `Machine\Microsoft\Windows NT\Audit\audit.csv` (MS-GPAC) aynı altyapıyla; alt kategori satırları GUID'le tek tek, öteki satırlar (seçenekler, global nesne erişimi) korunur; rollback satırın önceki halini yazar. **B3a** (kullanıcı kararı 2026-11-29): GPP **Local Users and Groups** (`Groups.xml`: yerel grup üyelikleri, yerel kullanıcılar parolasız; cpassword MS14-025'ten beri engelli, desteklenmez) ve **Services** (`Services.xml`: başlangıç tipi ve servis eylemi), GPP Registry ile aynı altyapı ve öğe bazında rollback. B3b (script'ler), B3c (Scheduled Tasks) ve B3d (öteki GPP türleri) şimdilik yok, ileride yeniden değerlendirilecek. MCP karar vermez: bir hak ya da grup ayarı yöneticinin DC'ye erişimini keserse rollback da MCP'den çalışamaz; README'de yazılır | Kullanıcı kararı (2026-11-29). Önce lab spike'ı; olumsuzsa kod yazılmaz. Spike ve lab testi için yönetim sunucusu geçici olarak test OU'suna taşınabilir (kullanıcı onayı); taşıma her durumda geri alınır. Spike (2026-11-29, GO): `IGroupPolicyObject` STA thread'de açıldı; `GetFileSysPath` domain DFS yolunu verir (`\\domain\SysVol`), bu yüzden dosya doğrudan `\\<pinlenmiş DC>\SYSVOL`'e yazılır; `Save(add)` sürümü artırdı, CSE çiftini `gPCMachineExtensionNames`'e ekledi, `LOAD_REGISTRY` ile açıldığında `Registry.pol`'ü korudu; dosya silinip `Save(remove)` çağrılınca CSE çifti kalktı; GPMC raporu bütün bölümleri okudu; istemcide `gpupdate` ile uygulandı; `Restore-GPO` birebir geri getirdi ve istemci kullanıcı hakkını ve bilinen security option'ı eski değerine döndürdü (listede olmayan keyfi registry değeri istemcide kaldı). Bir restricted group için yalnızca `__Memberof` satırı yazılırsa (`__Members` satırı olmadan) GPMC raporunun bütün güvenlik bölümü boşalır (lab 2026-11-29; GPMC iki satırı hep birlikte yazar) |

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
- Runspace `NoLanguage` modunda çalışır; AD ve GroupPolicy (`-SkipEditionCheck`) bu modda çalışıyor (spike 2). Ek modüller ilk kullanımda yüklenir (`AdCmdlets.RequiredModule`: GroupPolicy, LAPS, DnsServer). **Tek istisna:** DnsServer bir CDXML modülü; içe aktarılırken script modülü üretir ve PowerShell bunu `NoLanguage` oturumuna yüklemeyi reddeder ("different language mode than the module manifest"). Yalnızca bu `Import-Module` sırasında oturum `FullLanguage`'a alınır ve hemen geri döner; araya tool girdisi girmez, üretilen fonksiyonlar sonra diğer cmdlet'ler gibi `AddCommand` ile çağrılır (lab 2026-11-29).
- Cmdlet adları derleme zamanında sabit bir allowlist'ten gelir; LLM'den gelen değerler yalnızca **parametre değeri** olarak bağlanır.
- Geçici ADWS hataları ("invalid enumeration context", "connection ... unavailable", "Unable to contact the server") bir kez yeniden denenir; edit'lerde yalnızca okuma adımları yeniden denenir.
- Her komutta `-Server <pinlenmiş DC>`: bir edit'in önceki/sonraki okuması ve uygulaması **aynı DC'ye** gider (replikasyon gecikmesi yüzünden yanlış "önceki hal" okunmasın). DC, domain profili başına oturum boyunca sabitlenir.
- Çoklu domain: tool'lar opsiyonel `domain` parametresi alır (yoksa varsayılan profil). Forest genelinde arama Global Catalog üzerinden (`-Server <dc>:3268`) yapılır; GC'de olmayan attribute'lar için ilgili domain'e yönlendirilir.
- Komut başına zaman aşımı (`CancellationToken` → `PowerShell.Stop()`). Durdurma kısa bir ek sürede tamamlanmazsa runspace bırakılır ve sonraki komut için yenisi açılır (§2 #27 C); yazma komutlarının süresi ayrıdır (`Limits:WriteTimeoutSeconds`). CA (COM) ve güvenlik tanımlayıcısı (LDAP) çağrıları da aynı süreyle sınırlanır.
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
| GPO ayarlarını içe aktarma (`ad_import_gpo_settings`) | İçe aktarmadan hemen önce alınan hedef yedeğinden `Restore-GPO` (ayarlar, durum, açıklama, izinler). Geri yükleme gibi sürüm denetimi: GPO sonradan değiştiyse durur |
| GPO kopyalama (`ad_copy_gpo`) | Yeni GPO silinir (silme yoluyla, yani bu da geri alınabilir); linklenmişse kontrol durdurur |
| Advanced Audit alt kategorisi (`ad_set_gpo_audit_policy`) | `audit.csv`'deki alt kategori satırı önceki haline yazılır (olmayan satır silinir), ardından `IGroupPolicyObject.Save`; son satır kalkınca dosya silinir ve CSE kaydı düşer. Kontrol satırın şu anki halini kayıttaki sonraki halle karşılaştırır |
| GPP Registry değeri (`ad_set_gpo_preference_registry_value`) | O değerin önceki öğeleri (XML'leriyle birebir) şu anki öğelerinin yerine konur, dosyanın öteki değerleri değişmez; ardından `IGroupPolicyObject.Save`; son öğe kalkınca dosya silinir ve CSE kaydı düşer. Kontrol, değerin şu anki öğelerini kayıttaki sonraki öğelerle karşılaştırır |
| GPP yerel grup, yerel kullanıcı, servis (`ad_set_gpo_preference_local_group`, `_local_user`, `_service`) | Registry gibi: o grubun (SID'iyle ya da adıyla), kullanıcının (yerleşik hesapta RID'iyle) ya da servisin önceki öğeleri birebir geri konur, dosyanın öteki öğeleri değişmez. Kayıt `GpoPreference`, ayrıntıda `kind` (`LocalGroup`, `LocalUser`, `Service`; olmayan eski kayıtlar `Registry`). İstemcideki sonucu geri almaz (üye eklenmiş, servis kapalı kalır) |
| GPO güvenlik ayarı (`ad_set_gpo_user_right`, `_restricted_group`, `_security_option`, `_security_policy`) | `GptTmpl.inf`'teki değişen satırlar önceki değerlerine yazılır (olmayan satır silinir), ardından `IGroupPolicyObject.Save`; son ayar kalkınca dosya silinir ve CSE kaydı düşer. Kontrol, bu satırların şu anki halini kayıttaki sonraki halle karşılaştırır |
| ACL değişikliği (`ad_set_object_acl`) | Değişen bölümler (owner, DACL, SACL) değişiklikten önceki halleriyle geri yazılır; tutarlılık kontrolü bu bölümlerin şu anki halini kayıttaki sonraki halle karşılaştırır |
| Bilgisayar, gMSA, FGPP, genel nesne oluşturma | Oluşturulan nesne silinir (korumalıysa önce koruma kaldırılır) |
| DNS kaydı ekleme / silme / değiştirme | Değişikliğin kendi farkı geri alınır: eklediği kayıtlar (aynı veri ve TTL) silinir, sildikleri eski TTL'leriyle geri eklenir; adın başkalarınca eklenen kayıtları kalır. Tutarlılık kontrolü yalnızca bu kayıtlara bakar (eklenen hâlâ var mı, silinen geri gelmiş mi) |
| DNS zone oluşturma | Zone silinir (silme yoluyla, yani bu da geri alınabilir); SOA/NS dışında kayıt eklenmişse kontrol durdurur |
| DNS zone silme | Silmeden önce zone'un AD nesnesi, kayıt düğümleri ve ayarları kaydedilir. Geri alma: zone nesnesi Recycle Bin'den özgün adıyla, sonra kayıt düğümleri, sonra `Add-DnsServerPrimaryZone` (mevcut nesneyi yükler). Yalnızca AD'ye entegre birincil zone'larda ve Recycle Bin açıkken geri alınabilir |
| Sertifika şablonu yayınlama, şablon ayarı | Attribute değişikliği gibi: CA nesnesinin `certificateTemplates` listesi ya da şablon attribute'ları önceki değerlerine yazılır |
| Sertifika şablonu kopyalama | Şablon ve OID nesnesi birlikte silinir (tek kayıt, Recycle Bin açıksa geri alınabilir); bunun rollback'i ikisini Recycle Bin'den geri getirir (aynı GUID, OID, izinler). Şablon bir CA'da yayındaysa kontrol durdurur |
| Sertifika iptali | Yalnızca Certificate Hold nedeniyle yapılan iptal geri alınır (askıdan çıkarma); askıdan çıkarmanın rollback'i yeniden askıya alır. Diğer nedenler **geri alınamaz** (CA kalıcı iptali geri çevirmez) |
| Bekleyen isteği onaylama / reddetme, CRL yayını, CertSvc restart | **Geri alınamaz**; kaydedilir ve nedeni söylenir (verilmiş sertifika `ad_revoke_certificate` ile iptal edilebilir) |
| CA ayarı, CA izni | Önceki değer (yoksa değerin yokluğu) geri yazılır; etkinleşmesi için CertSvc yeniden başlatılmalı |
| Toplu (`ad_rollback_changes`) | Seçilen değişiklikler en yeniden eskiye geri alınır. Zaten geri alınanlar ve seçim içinde birbirini götüren değişiklik + rollback çiftleri atlanır, geri alınamayanlar raporlanır; ilk hatada durur ve kalanları bildirir. "Geri alınmış" zincirle hesaplanır: X'i Y geri aldı ve Y'yi Z geri aldıysa X yeniden yürürlüktedir, geri alınabilir (tekli `ad_rollback_change` için de geçerli; lab'daki AD CS toplu geri almasında bulundu) |

GPO ayarı, izni, geri yükleme ve içe aktarma değişikliklerinden önce ayrıca `Backup-GPO` ile bir güvenlik yedeği alınır; yedek kimliği değişiklik kaydındadır ve `ad_restore_gpo` ile GPO'nun o anki hali bütünüyle geri getirilebilir. Yedekler `<Changes:Path>\gpo-backups` altında durur. Her değişiklik kaydı sunucu sürecinin oturum kimliğini de taşır (`session`); "bu oturumda yaptığım her şeyi geri al" buna dayanır.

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
| `ad_copy_gpo` (Faz 10) | Bir GPO'nun bütün ayarlarıyla yeni bir GPO'ya kopyası (aynı ya da başka domain; izinler isteğe bağlı, linkler kopyalanmaz) | `Copy-GPO` |
| `ad_import_gpo_settings` (Faz 10) | Bir yedeğin bütün ayarlarını (güvenlik, audit, Preferences, script'ler dahil) var olan bir GPO'ya aktarma; hedefin ayarları bütünüyle değişir; isteğe bağlı migration table | `Backup-GPO`, `Import-GPO` |
| `ad_rollback_changes` | Toplu rollback (§6.4) | değişiklik kaydı |

Güvenlik ayarları (Faz 11, §2 #30; yalnızca ReadWrite, hepsi `dryRun`, yedek, değişiklik kaydı, rollback): `ad_set_gpo_user_right` (ekle/çıkar/listeyi ver/yapılandırılmamış), `ad_set_gpo_restricted_group` (members ve memberOf; yeni grupta ikisi de), `ad_set_gpo_security_option` (`[Registry Values]`, `MACHINE\…`), `ad_set_gpo_security_policy` (`[System Access]`, `[Kerberos Policy]`, `[Event Audit]`). Altyapı: `Core/Gpo/SecurityTemplate.cs` (ayrıştırma ve yazma, dokunulmayan satırlar korunur), `IGpoFiles` → `Edit/GpoFiles.cs` (SYSVOL ve `IGroupPolicyObject`). Okuma (her modda): `ad_get_gpo_security_settings`.

Advanced Audit Policy (Faz 13, §2 #30 B2): `ad_set_gpo_audit_policy` (alt kategori adı ya da GUID; NotConfigured, NoAuditing, Success, Failure, SuccessAndFailure), okuma `ad_get_gpo_audit_policy` (`includeNotConfigured`). Altyapı: `Core/Gpo/AuditCsv.cs` (satırlar GUID'le; öteki satırlar korunur), `Core/Gpo/AuditSubcategories.cs` (60 alt kategori, `auditpol /list /subcategory:* /v`'den üretildi), motor `Edit/EditEngine.GpoAudit.cs`.

GPP Registry (Faz 12, §2 #30, §13): `ad_set_gpo_preference_registry_value` (Computer/User; Create, Replace, Update, Delete; String, ExpandString, DWord, QWord, Binary, MultiString; `disabled`; `remove`), okuma `ad_get_gpo_preference_registry`. Altyapı: `Core/Gpo/PreferenceRegistry.cs` (`Registry.xml`; değerin ilk öğesi yerinde güncellenir, UID, hedefleme ve seçenekler korunur), motor `Edit/EditEngine.GpoPreferences.cs`.

GPP Local Users and Groups ve Services (Faz 14, §2 #30 B3a): `ad_set_gpo_preference_local_group` (Computer/User; yerleşik grup SID'iyle, öteki yerel grup adıyla; Create, Replace, Update, Delete; `newName`, `description`, `deleteAllUsers`, `deleteAllGroups`; üye girdileri tek tek: `addMembers`, `removeMembers`, `dropMembers`), `ad_set_gpo_preference_local_user` (yerel ad ya da `builtIn` Administrator/Guest; ad, tam ad, açıklama, hesap ve parola seçenekleri, son geçerlilik tarihi; parola yazılmaz, eski cpassword `clearStoredPassword` ile silinir), `ad_set_gpo_preference_service` (yalnızca Computer; başlangıç tipi NoChange/Automatic/Manual/Disabled, eylem NoChange/Start/Stop/Restart, bekleme; hesap ve kurtarma ayarları korunur); okuma `ad_get_gpo_preference_local_users_and_groups`, `ad_get_gpo_preference_services`. Altyapı: `Core/Gpo/PreferenceFile.cs` (bütün GPP dosyalarının ortak tabanı; `PreferenceRegistry` de buna taşındı), `Core/Gpo/PreferenceGroups.cs` (`Groups.xml`, yerleşik yerel grup tablosu), `Core/Gpo/PreferenceServices.cs` (`Services.xml`), `Edit/PreferenceSpecs.cs` (tür başına dosya, CSE çifti ve öğe anahtarı).

Okuma (Faz 10, her modda): `ad_list_gpo_backups` (bir yedek klasöründeki GPO yedekleri: yedek kimliği, GPO adı ve GUID'i, domain, zaman, açıklama; `bkupInfo.xml`'den). Varsayılan klasör sunucunun kendi `gpo-backups` klasörü; Microsoft Security Baseline gibi dış klasörler de verilebilir (§2 #27 B).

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

### 7.6 DNS — Faz 6
| Tool | Açıklama | Altyapı |
|---|---|---|
| `ad_list_dns_zones` | Zone'lar: tür, AD entegrasyonu, replikasyon kapsamı ve partition, dinamik güncelleme, ters zone, zone'un AD nesnesi | `Get-DnsServerZone` |
| `ad_get_dns_records` | Bir zone'un kayıtları; ad ve/veya türe göre; veri, TTL, dinamik kaydın zaman damgası | `Get-DnsServerResourceRecord` |
| `ad_find_dns_records` | Tüm birincil/ikincil zone'larda tam ad veya veride metin arama (bir IP'ye işaret eden A/PTR, bir host'u hedefleyen CNAME/MX/SRV) | `Get-DnsServerResourceRecord` her zone için |
| `ad_add_dns_record` (edit) | A, AAAA, CNAME, PTR, MX, SRV, TXT ekleme | `Add-DnsServerResourceRecord` |
| `ad_remove_dns_record` (edit) | Verilen alanlarla eşleşen kayıtları ya da adın o türdeki tüm kayıtlarını silme | `Remove-DnsServerResourceRecord -InputObject` |
| `ad_set_dns_record` (edit) | Adın o türdeki tek kaydı yapma (adres değiştirme, CNAME yeniden hedefleme, TTL) | sil + ekle |
| `ad_create_dns_zone` (edit) | AD'ye entegre birincil zone; ad ya da ağ kimliğinden ters zone | `Add-DnsServerPrimaryZone` |
| `ad_delete_dns_zone` (edit) | Zone'u kayıtlarıyla silme; Recycle Bin'den geri alınabilir | `Remove-DnsServerZone`, `Restore-ADObject` |

Kayıt adları zone'a göreli (`@` = zone'un kendisi) ya da zone içindeki tam ad olarak verilir. `Get-DnsServerResourceRecord -Name` düğümün kendisinin yanında yaprak alt düğümlerin kayıtlarını da döndürür (`HostName` sorgulanan düğüme göreli); düğümün kendi kayıtları sorgulanan adı taşır, motor yalnızca onları kullanır. Eksik zone ve ad `ObjectNotFound` (WIN32 9601/9714), adın olmayan türü hata değil (lab spike 2026-11-29). DNS sunucusu varsayılan olarak domain'in pinlenmiş DC'si; `dnsServer` ile başka bir DNS sunucusu DC'si seçilebilir.

### 7.7 AD CS — Faz 7 (adım A: AD tarafı)
| Tool | Açıklama | Altyapı |
|---|---|---|
| `ad_list_certificate_authorities` | Enterprise CA'lar (Enrollment Services): ad, host, yapılandırma dizesi (`host\ad`), CA sertifikası, yayındaki şablonlar, NTAuth'ta mı; NTAuth ve Certification Authorities sertifikaları | `Get-ADObject` (Configuration NC) |
| `ad_list_certificate_templates` | Şablonlar, çözümlenmiş: şema sürümü, OID, EKU/uygulama ilkeleri (adlarıyla), geçerlilik/yenileme, ad/kayıt/özel anahtar bayrakları, yetkili imza, anahtar boyu, yayınlayan CA'lar, Enroll/AutoEnroll/FullControl/WriteDacl/WriteOwner/WriteProperty hakları | `Get-ADObject`, DACL `AclParser` ile |
| `ad_get_certificate_template` | Tek şablon: yukarıdakiler + anahtar kullanımı, kritik uzantılar, verme ilkeleri, RA ilkeleri, yerini aldığı şablonlar, CSP'ler, ham pKI*/msPKI-* değerleri | `Get-ADObject` |
| `ad_publish_certificate_template` (edit) | Şablonu CA'da yayınlama / geri çekme | CA nesnesinin `certificateTemplates` attribute'u (attribute değişikliği gibi kaydedilir) |
| `ad_set_certificate_template` (edit) | Görünen ad, geçerlilik/yenileme, EnrolleeSuppliesSubject, yönetici onayı, yetkili imza sayısı, EKU'lar, dışa aktarılabilir anahtar, anahtar boyu, autoenrollment, ham bayraklar; minor revision artırılır | `Set-ADObject` (attribute değişikliği) |
| `ad_copy_certificate_template` (edit) | Konsoldaki "Duplicate Template" gibi: aynı ayarlar, forest OID'i altında yeni OID ve CN=OID'de OID nesnesi, şema ≥ 2, sürüm 100.0; yayınlanmaz, yeni şablonun varsayılan izinleri (Enroll yok) | `New-ADObject` ×2 |

Kayıt izinleri ayrı bir tool değildir: `ad_set_object_acl` ile `Certificate-Enrollment` / `Certificate-AutoEnrollment` genişletilmiş hakları verilir. Lab spike'ı (2026-11-29): yeni nesne şemanın varsayılan DACL'ını alır; CA yayın değişikliğini kendi DC'sinden ~15 sn içinde görür. ESC değerlendirmesi yoktur; tool'lar veriyi döner (§2 #26). CA tarafı (verilmiş/bekleyen sertifikalar, iptal, CRL, CA bayrakları) adım B'dir.

### 7.8 AD CS — Faz 8 (adım B: CA tarafı)
| Tool | Açıklama | Altyapı |
|---|---|---|
| `ad_get_ca_status` | CA türü, çağıranın CA rolleri, CA ayarları çözümlenmiş (`EditFlags`, `InterfaceFlags`, `AuditFilter`, `CRLFlags`, istek işleme, geçerlilik ve CRL süreleri, CRL/AIA yayın URL'leri), CA izinleri (ManageCA, ManageCertificates, Auditor, Operator, Read, Enroll), CertSvc durumu | `ICertAdmin2` (`GetConfigEntry`, `GetCAProperty`, `GetMyRoles`), CIM |
| `ad_list_ca_requests` | Veritabanındaki istekler/sertifikalar: durum (verilmiş, bekleyen, reddedilen, başarısız, iptal), isteyen, şablon, seri no, istek no, süresi yaklaşan, şu tarihten sonra gelen; sayfalı | `ICertView2` (kısıtlamalar CA'da uygulanır) |
| `ad_get_ca_request` | Tek istek/sertifika: tüm sütunlar, sertifikanın konusu, SAN'ları, EKU'ları, parmak izi, istek öznitelikleri | `ICertView2` |
| `ad_revoke_certificate` (edit) | İptal (neden ve geçerlilik tarihiyle) ya da askıdan çıkarma (`ReleaseHold`) | `ICertAdmin2::RevokeCertificate` |
| `ad_approve_certificate_request`, `ad_deny_certificate_request` (edit) | Bekleyen isteği onaylama / reddetme | `ResubmitRequest`, `DenyRequest` |
| `ad_publish_crl` (edit) | Temel veya delta CRL yayınlama (sonraki güncelleme CA'nın kendi süresinden) | `PublishCRLs` |
| `ad_set_ca_setting` (edit) | Bir CA ayarını değiştirme: bayrak ekleme/çıkarma adla, değer yazma, silme | `SetConfigEntry` |
| `ad_set_ca_permission` (edit) | CA izni ekleme/kaldırma | `Security` yapılandırma kaydı (`SetConfigEntry`) |
| `ad_restart_ca_service` (edit) | CA'daki CertSvc'yi durdurup başlatma | CIM `Win32_Service` (WinRM) |

Lab spike'ları (2026-11-29): yönetim sunucusunda `certadm.dll` Windows ile geliyor (ek RSAT gerekmedi); askıya alma → askıdan çıkarma çalışıyor, kalıcı iptalden sonra askıdan çıkarma CA tarafından reddediliyor (`ERROR_INVALID_DATA`); `SetConfigEntry` sayı, metin, bayt dizisi yazar, boş değer kaydı siler; `PublishCRLs`'te sıfır olmayan tarih CRL'nin `NextUpdate`'i olur, bu yüzden her zaman sıfır gönderilir. Ağ: CA'ya DCOM/RPC (135 + dinamik; AD CS rolü güvenlik duvarı kurallarını açar), restart ve servis durumu için WinRM (5985).

### 7.3 Resources
- `admcp://config/effective` (§5.4), `admcp://changes/{changeId}`

---

## 8. Güvenlik kontrolleri kataloğu — kaldırıldı (2026-11-29)

v0.2'deki kontrol kataloğu (KRB/DEL/PRIV/ACCT/DOM/ACL/GPO/PKI) ve mitigation fazı plandan çıkarıldı. Tespit ve düzeltme kararları kullanıcının AI'ının işidir; gerekli veriyi §7.1 tool'ları sağlar, düzeltmeleri §7.2 tool'ları yapar.

---

## 9. Lab ortamı

**Mevcut lab kullanılacak.** Elimizde olanlar: birden fazla domain/forest (iki yönlü forest trust dahil), zafiyetli nesne oluşturma izni, ActiveDirectoryMCP'ye ayrılmış bir yönetim sunucusu. AD CS yoktu; 2026-11-29'da ayrı bir VM'e lab CA'sı kuruldu (aşağıda).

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

**AD CS lab'ı (2026-11-29, kullanıcı onayıyla):** Lab forest'ında AD CS yoktu. ActiveDirectoryMCP'ye ayrılmış yeni bir VM'e (yalnızca izole lab ağında, domain üyesi) **Enterprise Root CA** kurulur. Forest genelinde etkisi vardır (Configuration NC'de Public Key Services, varsayılan şablonlar, DC'lerin otomatik sertifika alması ve LDAPS); lab başka bir projeyle paylaşıldığı için onun bulguları da değişir. **Kuruldu (2026-11-29):** CA sertifikası RSA 2048 / SHA256, 5 yıl; varsayılan şablonlar oluştu, 11'i CA'da yayında; NTAuth'ta CA sertifikası; yönetim sunucusundan `certutil -ping` yanıt veriyor. DC'ler ilk otomatik kayıtta sertifika alacak (kurulumdan ~10 dk sonra henüz almamıştı). DNS testleri lab domain zone'unda `admcp-e2e-*` kayıtları ve geçici test zone'ları (`198.18.x.0/24` ters zone'u dahil) kullanır, sonunda hepsini kaldırır.

## 10. Test stratejisi
- **Birim (AD gerektirmez):** Sahte executor ile parametre bağlama, kimlik çözme, limitler, `dryRun` farkı, önceki/sonraki okuma, değişiklik kaydı, her işlem türü için ters işlem üretimi ve çakışma (`force`) davranışı, DTO eşleme, hata eşleme, RFC 4515 escape.
- **Entegrasyon (lab):** Her tool test OU'sundaki seed verisine karşı; her edit uygulanıp `ad_rollback_change` ile geri alınabiliyor mu; silme + geri yükleme; büyük grup ve FSP davranışı; yetkisiz hesapla AD hatasının doğru dönmesi.
- **Protokol:** MCP Inspector (`npx @modelcontextprotocol/inspector`), ardından gerçek istemciler (yönetim sunucusunda Claude Code). `tests/lab/Invoke-SmokeTest.ps1`: Inspector CLI ile her read-only tool'u seed verisine karşı çağırıp PASS/FAIL raporlar. `tests/lab/Invoke-EditTest.ps1`: sunucuyu ReadWrite modda tek süreç olarak başlatıp stdio üzerinden JSON-RPC konuşur; test OU'su altında bir çalışma OU'su açar, her edit tool'unu uygular ve geri alır, sonunda her şeyi rollback ile kaldırır. `tests/lab/Invoke-AdminTasksTest.ps1`: ACL düzenleme, bilgisayar/contact/subnet/gMSA/FGPP oluşturma ve replikasyon, son oturum, LAPS okuma; sonda `session=current` ile temizlik. `tests/lab/Invoke-GpoTest.ps1`: aynı yöntemle `admcp-e2e-gpo-<saat>` GPO'su üzerinde her GPO tool'unu, silme + aynı GUID'le geri getirmeyi ve `ad_rollback_changes session=current` ile toplu temizliği dener; GPO yalnızca çalışma OU'suna linklenir. `tests/lab/Invoke-DnsTest.ps1`: domain zone'unda yalnızca `admcp-e2e-<saat>` adlarında her kayıt türünü ekler, değiştirir, siler ve geri alır; geçici bir ileri zone ve `198.18.2xx.0/24` ters zone'u açar, ileri zone'u silip Recycle Bin'den aynı nesneyle geri getirir, sonda `session=current` ile hepsini kaldırır. `tests/lab/Invoke-AdcsTest.ps1`: CA'ları, NTAuth'u ve şablonları okur; `admcp-e2e-tmpl-<saat>` kopyası açar, ayarlarını değiştirip geri alır, bir test grubuna Enroll verir, CA'da yayınlayıp geri çeker, kopyanın rollback'ini (şablon + OID silme) ve onun rollback'ini dener, sonda `session=current` ile hepsini kaldırır; CA'nın yayın listesi başlangıçtaki haline döner. `tests/lab/Invoke-CaTest.ps1`: yönetici onaylı `admcp-e2e-pend-<saat>` şablon kopyası açıp yayınlar, `certreq` (makine anahtarı, şablon `-attrib` ile) ile bir verilen ve iki bekleyen istek gönderir; onay, red, askı ve geri alma, kalıcı iptal, CRL, CA ayarı ve izni (geri almalarıyla) ve restart dener; sonda (ya da bir adım patlarsa `finally`'de) `session=current` ile geri alıp CertSvc'yi yeniden başlatır. Verilen/iptal edilen test sertifikaları CA veritabanında kalır.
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
| **6 — DNS** ✅ (2026-11-29) | §2 #25, §7.6. Spike: kayıt silmede eşleme, zone silme + geri getirme (2026-11-29: GO; `-RecordData` MX/SRV'de eşleşmiyor → `-InputObject`; zone özgün adıyla geri yüklenmeli) | Her DNS edit tool'u lab'da uygulanıp geri alınabiliyor (zone silme dahil); testler yeşil; dokümanlar güncel. **Sonuç:** 3 okuma + 5 edit tool'u (24 read-only, ReadWrite'ta 57 tool); kayıt rollback'i delta tabanlı (ilk tasarım kümeyi geri yüklüyordu; lab'daki toplu geri almada araya giren değişiklikleri sildiği için değiştirildi); 109 birim testi; lab DNS testi 10/10 (her kayıt türü, TTL, eşleşen silme, araya giren kayıtların korunması, geri gelen kaydın rollback'i durdurması, ileri ve ters zone, zone silme → aynı GUID ve kayıtlarla geri gelme, 24 değişikliğin `session=current` ile geri alınması); edit 26/26, GPO 12/12, admin 18/18, duman 22/22 regresyon; Claude Code dryRun → ekle → doğrula → geri al akışını doğru yürüttü |
| **7 — AD CS (adım A)** ✅ (2026-11-29) | §2 #26, §7.7. Lab'a Enterprise Root CA (kuruldu). Spike: PKI nesneleri, yeni OID'li kopya, yayınlama (2026-11-29: GO) | CA ve şablon tool'ları lab CA'sına karşı çalışıyor; şablon değişiklikleri geri alınabiliyor. **Sonuç:** 3 okuma + 3 edit tool'u (27 read-only, ReadWrite'ta 63 tool); toplu/tekli rollback'te geri alınmış rollback zinciri düzeltmesi; 119 birim testi; lab AD CS testi 12/12 (33 şablonun çözümlenmesi, kopya → ayar → Enroll → yayın → geri alma zinciri, `session=current`); duman 22/22, edit 26/26, GPO 12/12, admin 17/17, DNS 10/10 regresyon; Claude Code CA bul → kopyala → yayınla → doğrula → toplu geri al akışını doğru yürüttü |
| **8 — AD CS (adım B)** | §2 #4, #26, §7.8: CA tarafı (verilmiş/bekleyen sertifikalar, iptal, onay/red, CRL, CA ayarları ve izinleri, CertSvc restart; `certadm` COM API). Spike (2026-11-29: GO) | Her CA tool'u lab CA'sına karşı çalışıyor; geri alınabilenler (askı, ayar, izin) lab'da uygulanıp geri alınıyor, geri alınamayanlar öyle kaydediliyor; testler yeşil; dokümanlar güncel. ✅ (2026-11-29) **Sonuç:** 3 okuma + 7 edit tool'u (30 read-only, ReadWrite'ta 73 tool); `certadm` late-bound COM (`Edit/CaAdministration.cs`; .NET'in COM bağlayıcısı HRESULT'ları `FileNotFoundException` gibi .NET istisnalarına çevirir, eşleme `HResult` ile); restart, servis Running olduktan sonra CA DCOM'a yanıt verene kadar bekler; 127 birim testi; lab CA testi 14/14 (certreq ile verilen/bekleyen istekler, onay, red, askı → geri alma, kalıcı iptal, temel ve delta CRL, EditFlags/AuditFilter/değer değişiklikleri ve geri almaları, CA izni verme ve birebir geri alma, CertSvc restart, `session=current`); duman 22/22, edit 26/26, GPO 12/12, admin 18/18, DNS 10/10, AD CS 12/12 regresyon; Claude Code CA durumu → istek bulma → askı → geri alma akışını doğru yürüttü. Lab dersi: ilk test çalıştırması bir ara adımda patlayınca CA'da `EditFlags` ve bir izin değişikliği kaldı; ürünün rollback'iyle geri alındı, test artık her durumda `finally`'de oturumu geri alıp CA'yı yeniden başlatıyor |
| **9 — İnceleme ve sertleştirme** ✅ (2026-11-29) | §2 #27. Dört bağımsız inceleme, bulguların doğrulanması ve düzeltilmesi | Doğrulanan bulgular düzeltildi ya da bilinen sınır olarak belgelendi; birim ve lab testleri yeşil. **Sonuç:** (A) `domain` yalnızca forest'ın domain'leri (configuration partition'daki crossRef'ler), trust hedefleri (forest trust'ında alt domain'leri) ve profiller, DNS ve NetBIOS adıyla; `dnsServer` domain'in bir DC'si olmalı. (C) Executor'da gerçek zaman aşımı (durmayan runspace bırakılır, yenisi açılır; yazma süresi `Limits:WriteTimeoutSeconds`), CA COM ve güvenlik tanımlayıcısı çağrılarında da süre; edit kapısı yeniden girilebilir, çalışan edit yarıda iptal edilmez, yazdıktan sonra kayıttan önce patlayan edit `Incomplete` kaydı bırakır; rollback kontrol ile birlikte kapının altında. Diğer düzeltmeler: secret attribute'lar kayda ve audit log'a `***` (iç içe argümanlar dahil), `pwdLastSet`/`lockoutTime` geri alınamaz işaretlenir; üyelik ve taşıma kaynağı GUID ile; configuration partition'daki silmeler doğru Deleted Objects'te; alt ağaç geri yüklemesi kısmi hatayı `notRestored` ile kaydeder, geri alınması sonradan eklenen alt nesnede durur; GPO geri yükleme/geri getirme rollback'i sürüm denetimi; GPO linkleri OU GUID'iyle geri gelir; toplu rollback her adımda kaydı yeniden okur; DNS yarım kalan değişikliği kaydeder, sıkı IPv4 ve ters zone ağ kimliği, zone geri yüklemede dizin partition'ı ve dinamik güncelleme; şablon rollback'i minor revizyonu artırır, hak çözümlemesi devralınan/başka sınıfa ait ACE'leri atlar; CA: restart her durumda başlatır ve `ReturnValue`'yu denetler, seri no normalleştirme, iptal geri alma etkin tarihi korur, ayar değeri kapının altında hesaplanır; cursor sınırı (100), audit log çok süreçli yazım, gPLink toleransı. 141 birim testi; lab: duman 22/22, edit 26/26, GPO 12/12, admin 18/18, DNS 10/10, AD CS 12/12, CA 14/14, domain kısıtı 6/6 (bilinmeyen ad reddi, NetBIOS, child domain, trust, DC olmayan `dnsServer` reddi); lab temiz, CA başlangıç durumunda. Bilinen sınırlar README'de ("Known limitations") |
| **10 — Bütün GPO ayarları: şablon ve hazırlık GPO'su** ✅ (2026-11-29) | §2 #29, §6.4, §7.4. Spike (2026-11-29: GO) | `ad_copy_gpo`, `ad_import_gpo_settings`, `ad_list_gpo_backups` lab'da çalışıyor; içe aktarma ve kopya geri alınabiliyor (içe aktarmanın rollback'i GPO'yu birebir önceki haline getiriyor); testler yeşil; dokümanlar güncel. **Sonuç:** 1 okuma + 2 edit tool'u (31 read-only, ReadWrite'ta 76 tool); `Server/Tools/GpoBackupCatalog.cs` (yedek klasörü, `bkupInfo.xml`), motor `EditEngine.Gpo.cs` (`ImportGpoSettingsAsync`, `CopyGpoAsync`; yeni kayıtlar `GpoImport`, `GpoCopy`); GPO anlık görüntüsüne açıklama eklendi (içe aktarma onu da değiştirir). 151 birim testi; lab GPO testi 15/15 (hazırlık kopyası, `-CopyAcl` kopyası ve rollback'i, child domain'e kopya ve rollback'i, yedek listesi, ada göre en yeni yedekten içe aktarma ve rollback'i, 33 değişikliğin `session=current` ile geri alınması); duman 22/22, edit 26/26, admin 18/18, DNS 10/10, AD CS 12/12, CA 14/14 regresyon; Claude Code oluştur → ayar → hazırlık kopyası → değiştir → yedekle → listele → içe aktar → doğrula → toplu geri al akışını doğru yürüttü. Migration table yalnızca cmdlet'e geçiriliyor, lab'da denenmedi |
| **11 — GPO güvenlik ayarları (B1)** ✅ (2026-11-29; GPP Registry §13'te askıda) | §2 #30. Önce spike: STA'da `OpenDSGPO` + `GptTmpl.inf` + `Save`; sürüm ve CSE kaydı, dosyanın pinlenmiş DC'de olması, mevcut registry ayarlarının korunması, GPMC raporu, yönetim sunucusunda `gpupdate` sonrası uygulama, yedekten birebir dönüş; GPP Registry cmdlet'lerinin davranışı | Güvenlik ayarı tool'ları lab'da uygulanıp geri alınabiliyor; ayar istemcide uygulanıyor; testler yeşil; dokümanlar güncel. **Sonuç:** 1 okuma + 4 edit tool'u (32 read-only, ReadWrite'ta 81 tool). 167 birim testi; yeni lab testi `Invoke-GpoSecurityTest.ps1` 9/9 (sunucu yönetim sunucusunun GP DC'sine pinli; kullanıcı hakkı, security option, restricted group, hesap politikası; okuma tool'u ve GPMC raporu; yönetim sunucusu iş OU'suna taşınıp `gpupdate` ile iki zararsız ayarın uygulanması ve rollback'ten sonra eski değerlere dönmesi; `session=current` ile bilgisayarın geri taşınması, GPO ve OU'nun silinmesi); diğer yedi lab testi regresyonda yeşil; Claude Code GPO oluştur → deny hakkı (dry run) → security option → restricted group → okuma ve rapor → toplu geri al akışını doğru yürüttü. Lab dersi: restricted group'a tek satır yazan ilk sürüm GPMC raporunu boşalttı ve lab testinin o adımı yarıda kaldığı için iki ayar istemciye ulaştı (istemcide iz bırakmadı); test artık rollback'leri `finally` içinde yapıyor, tool iki satırı birlikte yazıyor. GPP Registry: resmi cmdlet String/ExpandString değerlerini bir karakter eksik yazıyor (PS 5.1 ve 7.6 SDK); Faz 12'de kendi `Registry.xml` yazıcımızla |
| **12 — GPP Registry** ✅ (2026-11-29) | §2 #30, §13 (seçenek 1). Önce spike: kendi yazdığımız `Registry.xml` + `Save` ile GPMC raporu, `Get-GPPrefRegistryValue` uyumu ve yönetim sunucusunda `gpupdate` sonrası tam değer; cmdlet'in DWord/Binary/MultiString biçimi ve dosya kodlaması örnek olarak | GPP Registry okuma ve edit tool'ları lab'da uygulanıp geri alınabiliyor; değer istemcide doğru uygulanıyor; testler yeşil; dokümanlar güncel. **Sonuç:** spike GO: istemci kendi dosyamızdaki "hello world"ü tam aldı (ExpandString genişletildi), `Save` CSE'yi ekledi ve user tarafında kullanıcı sürümünü artırdı; `Get-GPPrefRegistryValue` bizim doğru dosyamızı da bir karakter eksik okudu; cmdlet biçimi: UTF-8 + BOM, DWord/QWord büyük harfli 8/16 hane onaltılık, Binary büyük harfli onaltılık, MultiString `value` boşlukla birleşik + `<Values>`, eylemler C/R/U/D ve image 0/1/2/3, son öğe silinince dosya silinir. 1 okuma + 1 edit tool'u (33 read-only, ReadWrite'ta 83 tool); 181 birim testi; lab güvenlik ve GPP testi 10/10 (boşluklu string ve DWord istemcide tam, rollback'ten sonra GPO'da öğe ve CSE kalmadı), GPO testi iki kez 15/15, diğer lab testleri yeşil; Claude Code ekle → oku → değiştir → yalnızca o değişikliği geri al → toplu geri al akışını doğru yürüttü. Yan düzeltme: aynı saniyede alınan GPO yedekleri (`BackupTime` saniye çözünürlüklü) `bkupInfo.xml`'in yazılma zamanıyla sıralanıyor; lab GPO testinde bir kez "en yeni yedek" yanlış seçilmişti |
| **13 — Advanced Audit Policy (B2)** ✅ (2026-11-29) | §2 #30. Önce spike: lab'daki mevcut `audit.csv` örnekleri (yalnızca okunur), kendi yazdığımız `audit.csv` + `Save` ile CSE kaydı ve GPMC raporu, yönetim sunucusunda `gpupdate` sonrası `auditpol` ile alt kategorinin uygulanması ve ayar kalkınca istemcinin davranışı | Advanced Audit Policy okuma ve edit tool'ları lab'da uygulanıp geri alınabiliyor; ayar istemcide uygulanıyor; testler yeşil; dokümanlar güncel. **Sonuç:** lab'daki iki GPMC dosyası (lab'ı paylaşan başka bir projenin GPO'ları, yalnızca okundu) biçimi verdi: başlık satırı, `,System,Audit <ad>,{küçük harfli guid},<ayar>,,<0-3>`, CRLF, BOM yok; CSE çifti `{F3CCC681-B74C-4060-9F26-CD84525DCA2A}{0F3F3735-573D-9804-99E4-AB2A69BA5FD4}`. Spike GO: GPMC raporu "Advanced Audit Configuration" bölümünde gösterdi; istemci "Success and Failure", "No Auditing" (0) ve "Success" uyguladı; satır kalkınca "No Auditing"e döndü (başlangıç değeri de buydu). 1 okuma + 1 edit tool'u (34 read-only, ReadWrite'ta 85 tool); 191 birim testi; lab güvenlik + GPP + audit testi 11/11 (IPsec Driver istemcide uygulandı ve rollback'ten sonra döndü), diğer lab testleri yeşil; Claude Code üç alt kategori, NoAuditing ile NotConfigured farkı ve toplu geri alma akışını doğru yürüttü. Alt kategori listesi: Server 2019'da 60, 2025'te 59 (Access Rights yok) |
| **14 — GPP Local Users and Groups ve Services (B3a)** ✅ (2026-11-29) | §2 #30. Önce spike: kendi yazdığımız `Groups.xml` ve `Services.xml` + `Save` ile CSE kaydı (CSE ve snap-in GUID'leri istemcinin kayıt defterinden doğrulanır), GPMC raporu ve yönetim sunucusunda `gpupdate` sonrası uygulama | Okuma ve edit tool'ları lab'da uygulanıp geri alınabiliyor; ayar istemcide uygulanıyor; testler yeşil; dokümanlar güncel. **Sonuç:** CSE/snap-in çiftleri istemcinin kayıt defterinden: Local Users and Groups `{17D89FEC-5C44-4972-B12D-241CAEF74509}{79F92669-4224-476C-9C5C-6EFB4D87DF4A}`, Services `{91FBB303-0CD5-4055-BF42-E512A681B325}{CC5746A9-9B74-4BE5-AE2E-64379C86E0E4}`; biçim MS-GPPREF 2.2.1.11 ve 2.2.1.19 (UTF-8 + BOM). Spike GO: istemci yerel gruba üye ekledi ve çıkardı (ADD/REMOVE, SID ile), yerel hesabı güncelledi (devre dışı, tam ad, açıklama, parola süresiz) ve sildi, servisi DISABLED, MANUAL + START ve STOP ile uyguladı; parolasız Create istemcide 0x800708C5 ile uygulanmadı (parola ilkesi); `DELAYED_AUTOSTART` uygulanmadı, istemci DLL'i `AUTODELAYED`'ı tanıyor ama GPMC'nin düzenleyicisi yalnızca NOCHANGE/AUTOMATIC/MANUAL/DISABLED yazıyor, desteklenen küme bu. GPMC raporu dosyayı olduğu gibi gösteriyor (değerleri doğrulamıyor), doğrulama istemcide. 2 okuma + 3 edit tool'u (36 read-only, ReadWrite'ta 90 tool); 210 birim testi; lab GPO istemci testi 13/13 (RDU'ya üye, test hesabı ve TapiSrv istemcide uygulandı, sonra üye çıkarma, hesap silme ve servis başlatma; rollback'ten sonra GPO'da öğe ve CSE kalmadı, istemci testin `finally`'siyle başlangıç durumunda); duman 22/22, edit 26/26, GPO 15/15, admin 18/18, DNS 10/10, AD CS 12/12 regresyon (CA testi bu değişiklikte çalıştırılmadı: CA koduna dokunulmadı); Claude Code bağlanmamış GPO'da Administrators'a üye (dry run, sonra uygula), yerleşik Guest'i kapatma, Spooler'ı Disabled + Stop, okuma ve toplu geri alma akışını doğru yürüttü |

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
- GPP Registry nasıl yazılsın → **1**: `Registry.xml`'i (MS-GPPREF) B1 altyapısıyla kendimiz okuyup yazmak (§2 #30). Gerekçe: lab spike'ında resmi `Set-GPPrefRegistryValue` String ve ExpandString değerlerini bir karakter eksik yazdı ("hello world" → "hello worl"; Windows PowerShell 5.1'de ve sunucunun PowerShell 7.6 SDK runspace'inde aynı), `Get-GPPrefRegistryValue` bir karakter daha düşürüyor; DWord, QWord, Binary, MultiString doğru. Değerlendirilen diğerleri: cmdlet'i yalnızca string olmayan tiplerde kullanmak, ertelemek (2026-11-29)
- Bütün GPO ayarları için arayüz → **A**: resmi `Copy-GPO` / `Import-GPO` ile şablon ve hazırlık GPO'su yolu (§2 #29). Değerlendirilen diğerleri: AGPM'in kendisi (MDOP desteği 2026-04-14'te bitti; ayar düzenleme yine GUI editörde), belgelenmiş `IGroupPolicyObject` COM arayüzü (gpedit.dll; sürüm ve CSE listesi) + açık spesifikasyonlu ayar dosyası biçimleri (MS-GPSB, MS-GPAC, MS-GPPREF, MS-GPSCR) için özel kod, ticari üçüncü taraf araçlar (2026-11-29)
- Grup üyeleri yöntemi → **A**: `Get-ADGroupMember` kalır; 5000 üstünde anlaşılır hata + `ad_search_objects` ile alternatif filtre bilgisi (§5.2). Değerlendirilen diğerleri: B (`member` + matching-rule-in-chain + `primaryGroupID`), C (A, hata olursa B) (2026-11-29)
- Trust'ı olmayan forest → ayrı kurulum: o forest'ta admin oturumu açılabilen ayrı bir yönetim makinesinde ayrı MCP istemcisi + ActiveDirectoryMCP. Kod değişikliği yok, README'de belgelenir (Faz 3). Trust'lı forest'lar tek kurulumla çalışır (lab'da doğrulandı) (2026-11-29)
- Telif sahibi → forestall.io (NOTICE, `Directory.Build.props`) (2026-11-29)
- Proje adı → ActiveDirectoryMCP; versiyon kontrolü önce yerel git, sonra GitLab (2026-11-29)
- Dil → tool açıklamaları ve çıktılar tamamen İngilizce; README İngilizce (§2 #19)
- Açık kaynak → Apache-2.0 (§2 #9)
- Lab → mevcut lab; çoklu domain/forest var; AD CS yoktu, 2026-11-29'da ayrı VM'e Enterprise Root CA kuruldu (§9)
- Geliştirme makinesi → T3; .NET 10 SDK (10.0.403) kurulu. Lab yönetim makinesi ayrı, ActiveDirectoryMCP'ye ayrılmış sunucu (§9)
- Kod imzalama → yok; yalnızca kaynak kod dağıtılır (§2 #10, §12.3)
- Parola sıfırlama teslimi → parola tool sonucunda döner (§6.5)
- Website → yok; doküman README (§2 #1)
- MCP'nin rolü, okuma kısıtı, edit akışı, silme, kapsam, rollback → §2 #13–18 (2026-11-29)
