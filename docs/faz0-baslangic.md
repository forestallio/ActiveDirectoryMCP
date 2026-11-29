# Faz 0 — Başlangıç

Faz 0'ın tam tanımı: [PLAN.md](../PLAN.md) §11. Lab'a özgü adlar, IP'ler ve erişim ayrıntıları bu dosyada değil, yerel (commit edilmeyen) notlardadır.

## 1. Ortam (tamamlandı, 2026-11-29)

- **Geliştirme makinesi (T3):** .NET 10 SDK ve git kurulu; derleme ve birim testler burada. Domain üyesi değil, lab ağına doğrudan yolu yok.
- **Lab yönetim sunucusu:** ActiveDirectoryMCP için kuruldu; lab domain'ine üye, RSAT (AD + GPMC + DNS), Node LTS, Git ve Claude Code kurulu. T3'ten WinRM run-as uç noktası ve RDP ile erişilir (PLAN §9).
- `scripts/Test-DevEnvironment.ps1` salt okuma ön koşul kontrolüdür (OS, PowerShell, domain üyeliği, RSAT modülleri, ADWS erişimi, .NET 10 SDK, git, Node, dış erişim):

```powershell
.\scripts\Test-DevEnvironment.ps1
.\scripts\Test-DevEnvironment.ps1 -Domain child.corp.example, other-forest.example
```

`FAIL` satırları zorunlu eksiklerdir; `WARN` satırları opsiyoneldir. T3'te AD modülü ve domain üyeliği beklenen şekilde eksiktir; betik yönetim sunucusunda temiz geçmelidir.

## 2. Git deposu ve repo iskeleti (tamamlandı, 2026-11-29)

PLAN.md §12.1'e göre:
- Yerel git, varsayılan dal `main`. GitLab'a daha sonra taşınacak.
- `.gitignore`, `.gitattributes` (ortama özel config, `appsettings.local.json`, audit çıktıları, lab değerleri), `.editorconfig`
- `LICENSE` (Apache-2.0), `NOTICE`, `README.md`, `SECURITY.md`
- `global.json`, `Directory.Build.props`, `Directory.Packages.props` (paket sürümleri spike'larda, güncel sürüm kontrol edilerek eklenir)
- GitLab'a push edilmeden önce lab'a özel bilgi kalmadığı kontrol edilir.

## 3. Lab hazırlığı (tamamlandı, 2026-11-29)

PLAN.md §9'a göre:
- [x] Test OU'su `OU=ActiveDirectoryMCP-Test`
- [x] Test hesapları: `admcp-user` (standart), `admcp-helpdesk` (test OU'suna GenericAll), `admcp-admin` (Domain Admins)
- [x] `tests/lab/Seed-Lab.ps1`: kullanıcılar, iç içe gruplar, 5100 üyeli büyük grup, forest'lar arası FSP üyeliği, bilgisayarlar, contact'lar, silinmiş nesneler. İdempotent; `-Cleanup` kendi OU'sunu siler. DC snapshot'ına dönülmez.

```powershell
# Yönetim sunucusunda, lab domain admin'i olarak:
.\tests\lab\Seed-Lab.ps1 -LabDomain <lab-domain> -TestAccountPassword (Read-Host -AsSecureString) -ForeignMember <trusted-domain>\<sam>
.\tests\lab\Seed-Lab.ps1 -LabDomain <lab-domain> -Cleanup
```

## 4. Spike'lar (1–3 tamamlandı, 2026-11-29: GO)

Her spike küçük ve atılabilir bir prototiptir (`spikes/`). Sonuçlar: [docs/spikes.md](spikes.md). Açık kalan: >5000 üyeli grup testi (lab seed'i ile).

| # | Spike | Başarı kriteri |
|---|---|---|
| 1 | .NET 10 + `ModelContextProtocol` 2.x stdio "hello" tool'u | Tool, MCP Inspector'da ve yönetim sunucusundaki Claude Code'da görünür ve çağrılabilir |
| 2 | `Microsoft.PowerShell.SDK` 7.6 runspace'inde `ActiveDirectory` ve `GroupPolicy` | `Get-ADUser` ve `Get-GPO` süreç içinden çalışır; `NoLanguage` modu denenir; modül yükleme süresi ölçülür; `Get-ADGroupMember -Recursive` büyük grup ve FSP davranışı ile `Get-ADObject -Properties nTSecurityDescriptor` okuması doğrulanır |
| 3 | Self-contained publish | Paket, .NET kurulu olmayan yönetim sunucusunda çalışır; single-file publish de denenir |

Faz 0 bittiğinde her spike için go/no-go kararı verilir ve gerekirse PLAN.md güncellenir.
