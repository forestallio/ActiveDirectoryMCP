# Faz 0 spike sonuçları (2026-11-29)

**Ortam:** Derleme T3'te. Testler lab yönetim sunucusunda: Windows Server 2025, .NET kurulu değil, RSAT ActiveDirectory 1.0.1.0 + GroupPolicy. Kimlik lab domain admin. Lab: bir forest'ta kök + child domain, iki yönlü forest trust'lı ayrı bir forest.

**Paketler (2026-11-29'da kontrol edildi):** `ModelContextProtocol` 2.4.0, `Microsoft.Extensions.Hosting` 10.0.15, `Microsoft.PowerShell.SDK` 7.6.10 (runtime .NET 10.0.14). `Microsoft.PowerShell.SDK` 7.7.x `net11.0` hedeflediği için kullanılmadı.

Kod: `spikes/Spike1.McpHello`, `spikes/Spike2.PsAd`. Lab domain adları koda yazılmadı; komut satırından verildi.

| # | Spike | Karar |
|---|---|---|
| 1 | stdio MCP "hello" | **GO** |
| 2 | PowerShell SDK 7.6 + ActiveDirectory/GroupPolicy | **GO** (tek runspace, `-SkipEditionCheck`, Modules kopyası ile) — >5000 üyeli grup davranışı lab seed'iyle test edilecek |
| 3 | Self-contained publish | **GO** (klasör publish) |

---

## Spike 1 — stdio MCP sunucusu

- `Host.CreateApplicationBuilder` + `AddMcpServer().WithStdioServerTransport().WithToolsFromAssembly()`. Loglar `ClearProviders()` + `AddConsole(LogToStandardErrorThreshold = Trace)` ile stderr'e; stdout yalnızca JSON-RPC.
- **MCP Inspector CLI 2.15.0** (T3, Node 22): `tools/list` tool'u şemasıyla ve `readOnlyHint`/`idempotentHint` annotation'larıyla döndü; `tools/call` sonuç verdi.
- **Claude Code 2.1.332** (yönetim sunucusu, `claude -p --mcp-config ... --strict-mcp-config`): tool çağrıldı; sunucu adminin domain kimliğiyle ve .NET kurulu olmayan makinede self-contained single-file exe olarak çalıştı. ~9 sn.

## Spike 2 — PowerShell SDK 7.6 içinde ActiveDirectory ve GroupPolicy

### ActiveDirectory
- `PSModulePath` System32'deki Windows PowerShell modül yolunu içeriyor; modül **native Core** olarak yükleniyor (Manifest), ~370–410 ms.
- `Get-ADDomainController -Discover` 13 ms, `Get-ADDomain` ~50 ms, `Get-ADUser` (50 sonuç) 23 ms, Domain Admins `-Recursive` 29 ms.
- Child domain ve trust'lı ayrı forest: DC bulma + `Get-ADDomain` çalışıyor. Global Catalog araması (`<root>:3268`) çalışıyor.
- **`nTSecurityDescriptor`:** `ActiveDirectorySecurity` döner. `PSObject` üzerinden `Access`/`Sddl`/`Owner` **boş** gelir (PowerShell tip verisi uygulanmıyor). `DirectoryObjectSecurity` API'si ile okundu: owner, 57 ACE (47'si object ACE), SDDL. Bu API'ler Windows'a özgü (CA1416) → hedef framework `net10.0-windows`.
- **Foreign security principal'lar:** Forest'lar arası FSP üyeliği olan gruplarda ve builtin `Users` / `Pre-Windows 2000 Compatible Access` gruplarında `Get-ADGroupMember` (direkt ve `-Recursive`) hata vermedi. `-Recursive` yalnızca yaprak üyeleri döner ve well-known SID FSP'lerini atlar (`Users`: direkt 3 → recursive 1; `Pre-Windows 2000`: 1 → 0). Tool açıklamasında belirtilecek.
- **>5000 üyeli grup:** henüz test edilmedi; lab seed'i gerekiyor.

### GroupPolicy
SDK yerleşik modül manifestlerini (`Microsoft.PowerShell.Utility` vb.) `runtimes\win\lib\net10.0\Modules` altına koyuyor; PowerShell bunları `$PSHOME\Modules` (uygulama dizini) altında arıyor.

| Session | Yerleşik modüller `$PSHOME\Modules`'ta | Import | Sonuç |
|---|---|---|---|
| `CreateDefault2()` | yok | normal / `-SkipEditionCheck` | ❌ `Microsoft.PowerShell.Utility` bulunamıyor |
| `CreateDefault2()` | var (publish'te kopyalandı) | normal | ✅ compat proxy (Windows PowerShell 5.1), 500–900 ms |
| `CreateDefault2()` | var | `-SkipEditionCheck` | ✅ native, 20–60 ms |
| `CreateDefault()` | fark etmez | normal / `-SkipEditionCheck` | ✅ |

- `-SkipEditionCheck` ile modül .NET 10 içine yükleniyor; `Get-GPO -All` (3 GPO) ve `Get-GPOReport -ReportType Xml` (24 KB) çalışıyor.
- Compat proxy script fonksiyonlarından oluşuyor; `NoLanguage` modunda çalışmıyor.

### Dil modları
`NoLanguage` ve `ConstrainedLanguage`: ActiveDirectory import + `Get-ADDomain` ve GroupPolicy (`-SkipEditionCheck`) + `Get-GPO` çalışıyor.

### Eşzamanlılık
Her senaryoda 40 çağrı (`Get-ADDomain` / `Get-ADUser`), iki tur:

| Senaryo | Tur 1 | Tur 2 |
|---|---|---|
| Pool, 4 runspace, `AD:` sürücüsü açık | 40/40, 32,8 sn | 40/40, 30,6 sn |
| Pool, 4 runspace, `ADPS_LoadDefaultDrive=0` | 40/40, 0,1 sn | **36/40**: 2× "invalid enumeration context", 1× "Unable to contact the server", 1× "connection ... unavailable" |
| Tek runspace, seri | 40/40, 0,8 sn | 40/40, 0,9 sn |

Önceki tam çalıştırmalarda da paralel 8 çağrının 2'si aynı hatayla düştü. ActiveDirectory modülü aynı süreçteki paralel runspace'lerde güvenilir değil.

### Sonuç
- **Tek runspace, seri yürütme** (kuyruk); çağrı başına ~20 ms yeterli.
- `CreateDefault2()` + yerleşik modüllerin publish'te `$PSHOME\Modules`'a kopyalanması (MSBuild hedefi, `spikes/Spike2.PsAd/Spike2.PsAd.csproj`).
- `GroupPolicy` `-SkipEditionCheck` ile; runspace `NoLanguage`; `ADPS_LoadDefaultDrive=0`.
- Geçici ADWS hataları bir kez yeniden denenir.

## Spike 3 — self-contained publish

| Paket | Dosya | Boyut | Yönetim sunucusunda (.NET yok) |
|---|---|---|---|
| Spike 1 klasör | 225 | 81 MB | ✅ |
| Spike 1 single-file | 1 exe | 74 MB | ✅ (Claude Code ile) |
| Spike 2 klasör (+ Modules kopyası) | ~560 | 129 MB | ✅ tüm testler |
| Spike 2 single-file, native kütüphaneler gömülü | 36 (Modules/runtimes açıkta) | 123 MB | ✅ |
| Spike 2 single-file, tüm içerik gömülü | 1 exe | 122 MB | ⚠️ AD çalışıyor; ilk açılışta `%TEMP%\.net\...`'e açılıyor (~10 sn), `CreateDefault2` + GroupPolicy çalışmıyor |

- Paket SMB ile 10 sn'de kopyalandı (528 MB).
- **Öneri:** klasör publish. Single-file gerçek tek dosya olmuyor ya da `%TEMP%`'e açılıyor; kaynaktan kendi derleyen kullanıcı için kazancı yok.

## Açık kalanlar
- >5000 üyeli grupta `Get-ADGroupMember` davranışı (lab seed'i ile).
- Lab hazırlığı: test OU'su, test hesapları, `tests/lab/Seed-Lab.ps1`.
