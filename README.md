# NL-2026-001
# ERROR-5 — dompdf < 3.1.6 embutido (A06, componente desatualizado vulnerável)

- **Classe:** OWASP **A06** (Vulnerable & Outdated Components). Lead vindo da caça de cadeia de suprimentos
  (`provisionamento/inventario_componentes.py`), 25/12/2026.
- **Componente:** `dompdf/dompdf`, **corrigido em 3.1.6** (lote de advisories de ~jul/2026).
- **Advisories na versão < 3.1.6:**
  - **CVE-2026-56722 / GHSA-cx96-42px-69fm** — **leitura de arquivo local** via validação indevida de caminho em
    imagens SVG como data-URI (confidencialidade). É o mais sério.
  - CVE-2026-59941 / GHSA-8hg6-c449-896m — consumo de recurso via BMP (DoS, CVSS 7.5).
  - CVE-2026-59942 / GHSA-f5gf-2cj8-52g2 — DoS por bitmap grande.
  - CVE-2026-55555 / GHSA-7x2p-4jvh-6384 — oráculo de existência de arquivo via `@font-face` (CVSS 7.5).
  - (Confirmar o range exato e o GHSA na fonte antes de qualquer contato com fornecedor.)

## Plugins afetados (versão embutida lida do zip público)

| plugin | dompdf embutido | < 3.1.6? |
|---|---|---|
| `pdf-generator-for-wp` | **3.1.0** | sim |
| `print-invoices-packing-slip-labels-for-woocommerce` | **3.1.5** | sim (por 1 patch) |

Fonte da versão: arquivo `vendor/dompdf/dompdf/VERSION` dentro do zip. Só leitura; nada executado.

## Raiz: a falha do dompdf é por USO de outra dependência (php-svg-lib) — cadeia transitiva

O GHSA-cx96-42px-69fm (CVSS 6.3, Moderate) descreve: o `Options::validateLocalUri()` do dompdf checa o chroot, **mas
o caminho data-URI pula essa checagem**; o SVG vai para o **`dompdf/php-svg-lib`**, que é quem lê o arquivo. Confirmado
lendo o código embutido em `pdf-generator-for-wp` (caminho **aninhado**:
`package/lib/dompdf/**vendor/dompdf/php-svg-lib**` — dep transitiva dentro do vendor do dompdf):

- `src/Svg/Document.php:57` → `public $allowExternalReferences = true;` (default liga refs externas).
- `src/Svg/Tag/Image.php:60-68` → bloqueia só `phar://`; com `allowExternalReferences` ligado, um `href` **local sem
  esquema** passa e chama `drawImage($href)`.
- `src/Svg/Surface/SurfaceCpdf.php:172` e `SurfacePDFLib.php:162` → se o `$image` não começa com `data:`,
  `$data = file_get_contents($image)` → **leitura de arquivo local irrestrita** (ex.: `<image href="/etc/passwd">`
  dentro de um SVG data-URI). CWE-22/CWE-200.

**Lição (apontada pelo dono, 25/12/2026):** a vulnerabilidade de um componente pode estar no **componente que ele
usa**. Inventariar só o topo (`vendor/org/lib`) não basta; é preciso descer nas deps **transitivas/aninhadas** — o
sink real estava uma camada abaixo (`dompdf` → `php-svg-lib`). A `inventario_componentes.py` foi ajustada para marcar
deps aninhadas.

## Estado honesto (o que está provado e o que não está)

**Princípio (dono, 25/12/2026): algo é vulnerável por usar um componente vulnerável.** Pela cadeia
`plugin → dompdf <3.1.6 → php-svg-lib`, os dois plugins **são afetados por A06** — isso é fato, não hipótese. O que a
alcançabilidade decide **não é se A06 se aplica** (aplica), e sim a **severidade/impacto** (de "higiene: atualize a
dependência" a "ativamente explorável, com CVSS e aviso coordenado").

- **PROVADO (fato A06):** os dois plugins empacotam dompdf abaixo da versão corrigida (3.1.6), e o código vulnerável
  do `php-svg-lib` está presente — logo estão **afetados por A06 por usar um componente vulnerável**. Isto é verificável e já
  justifica uma **nota de cortesia** a cada fornecedor: "atualize o dompdf embutido para ≥ 3.1.6".
- **NÃO PROVADO (severidade/exploração no plugin):** para afirmar que o plugin é *explorável*, é preciso mostrar que
  um atacante consegue **chegar ao caminho vulnerável** — i.e., influenciar o HTML/SVG que o dompdf renderiza (ex.:
  data-URI SVG numa fatura/relatório gerado a partir de dado controlado pelo atacante). Se o plugin só renderiza
  template de admin com dado confiável, o impacto cai muito. **Isto exige ler o uso do dompdf no plugin e provar na
  `lab-wordpress` antes de qualquer alegação de severidade ou relato com CVE.**

## Alcançabilidade em `pdf-generator-for-wp` (análise estática, 25/12/2026)

- **O plugin liga `isRemoteEnabled`/`enable_remote = true` em TODA chamada ao dompdf** (`common/class-...-common.php`
  372, 389, 418, 677, 913, 1225; `includes/...-global-functions.php` 326; `enable_remote=>true`). Ou seja, opta
  explicitamente por permitir recursos remotos/locais — isso **mantém o caminho do `php-svg-lib` aberto**.
- **Fonte do HTML renderizado:** o fluxo público (`[WORDPRESS_PDF]` / botão guest) converte o **conteúdo do post**
  em PDF. Logo o HTML é controlado por **quem edita o post** (precisa de capacidade de edição), não por um anônimo.
- **Caminho de ataque plausível (a provar):** um usuário de **baixo privilégio (Autor/Colaborador)** insere no próprio
  post um SVG com `<image href="/var/www/html/wp-config.php">` (direto ou via `<img src="data:image/svg+xml;...">`),
  gera o PDF e **lê um arquivo arbitrário do servidor** embutido no PDF (CWE-22/200). Severidade hipotética: **LFR
  autenticado de baixo privilégio** (ex.: credenciais do banco em `wp-config.php`).
- **Caminhos não-autenticados checados e LIMPOS:** `wp_ajax_nopriv_upload_pdf_page_image` exige nonce `fb_fetch_pdf`
  + `wp_handle_upload(test_form=false)` (bloqueia PHP); `wps_pgfw_fb_fetch_pdf` tem nonce + `upload_files` + allowlist
  http/https + `wps_pgfw_host_is_public()` + `redirection=>0` (SSRF bem defendido). Não são vetor.

## Provado na `lab-wordpress` (25/12/2026) — resultado e severidade real

PoC em [`ERROR-5-poc-chroot-bypass.php`](ERROR-5-poc-chroot-bypass.php), rodada com `wp eval-file` na `lab-wordpress`
(`pdf-generator-for-wp` 1.6.6, dompdf 3.1.0). Marcador: PNG 2×2 vermelho válido em `/etc/nocta-marker.png`
(fora do chroot do dompdf, que por padrão é a própria pasta do dompdf — `Options::__construct`).

**Três testes, três resultados diferentes — o bug é mais estreito do que a hipótese inicial:**

1. **`<img src="/etc/nocta-marker.png">` (caminho local direto):** dompdf detecta que o arquivo está fora do
   `chroot` (`Image\Cache::resolve_url`) e **bloqueia** — a página renderiza o ícone de "imagem quebrada"
   (`$broken_image`, confirmado pelos comandos de desenho do retângulo+X na PoC). **Protegido.**
2. **`<svg><image href="...local..."/></svg>` inline no HTML do post:** dompdf **não processa** a tag `<svg>` crua
   como elemento de imagem — é simplesmente ignorada (nada no PDF, nenhum erro). **Não é vetor** (inline SVG puro no
   corpo HTML não chega nem a passar pelo parser de SVG do dompdf).
3. **`<img src="data:image/svg+xml;base64,...">` com `<image xlink:href="/etc/nocta-marker.png">` dentro do SVG:**
   **bypass confirmado.** O PDF gerado contém um XObject `/I1` real (`/Subtype /Image /Width 2 /Height 2`, não o
   ícone de quebrado) cujos bytes, decodificados, são **exatamente** os pixels do nosso marcador (`FF 00 00` ×4,
   vermelho) — o arquivo fora do chroot foi lido e embutido byte-a-byte no PDF. **CWE-22/200 confirmado,
   reproduzido, não hipótese.**

**Mas o vetor 3 exige `unfiltered_html`:** repetindo o teste 3 como usuário `autor1` (role `author`, sem a
capability `unfiltered_html` — confirmado `current_user_can('unfiltered_html') === false`), o **WordPress** (não o
plugin, não o dompdf) **sanitiza o conteúdo antes de salvar** (`wp_kses_post` no `content_save_pre`) e **remove o
esquema `data:` do atributo `src`** (`src="data:image/svg+xml;base64,..."` vira `src="image/svg+xml;base64,..."`),
quebrando o payload antes de ele chegar ao dompdf. Confirmado por leitura do `post_content` salvo.

### Classificação OWASP / CWE (qualificação final)

| eixo | valor | por quê |
|---|---|---|
| **OWASP Top 10 2021 (primário)** | **A06 — Vulnerable and Outdated Components** | é a causa-raiz provada: dompdf 3.1.0 embutido, componente desatualizado, com falha corrigida a montante em 3.1.6 |
| **OWASP Top 10 2021 (secundário, no sink)** | **A01 — Broken Access Control** (sub-caso: path/chroot bypass) | o sink em si é controle de acesso a arquivo quebrado — o `chroot` do dompdf é um controle de acesso, e o caminho SVG-em-data-URI o contorna |
| **CWE do componente** | **CWE-1104** (uso de componente de terceiro desatualizado/vulnerável) | é o que o A06 cobre formalmente |
| **CWE do sink** | **CWE-22** (Path Traversal / restrição imprópria de caminho) + **CWE-200** (exposição de informação) | leitura de arquivo fora do diretório restrito, cujo conteúdo é exposto no PDF gerado |
| **CVSS de referência (upstream, dompdf)** | 6.3 Moderate (GHSA-cx96-42px-69fm) | severidade do componente em si, sem considerar o gate do WordPress |
| **Severidade real nesta cadeia (plugin + WordPress)** | **Baixa — requer `unfiltered_html`** | o gate de capability do WordPress (não o plugin, não o dompdf) reduz o alcance a quem já tem a capability mais alta de um site single-site (Administrador); não há escalonamento de privilégio nem bypass de autenticação demonstrado |

**Por que não é A01 "puro" no nível do achado:** A01 do OWASP é sobre o atacante contornar uma autorização para agir
além do que lhe foi concedido. Aqui, quem explora precisa *já* ter `unfiltered_html` — não há elevação de privilégio
provada. Por isso a classificação primária fica em **A06** (o componente é, de fato, vulnerável e desatualizado,
isso é fato objetivo e não depende de quem ataca) e o A01 entra só como nota técnica do mecanismo do sink (o chroot é
quebrado *dentro* do processo de renderização, não que o atacante ganhe privilégio novo no WordPress).

- **Limite adicional:** mesmo com `unfiltered_html`, só se lê o que decodifica como imagem válida (PNG/JPEG/GIF/BMP)
  — um arquivo de texto comum (ex. `wp-config.php`) falha na detecção de tipo (`getimagesize`) e **não aparece no
  PDF** (confirmado: teste com marcador `.txt` não gerou XObject nenhum, silêncio total). Isto não é disclosure
  genérica de texto; é leitura de **arquivos que são imagens**, fora do sandbox do dompdf.
- **Vetor mais promissor, não testado ainda:** `print-invoices-packing-slip-labels-for-woocommerce` (dompdf 3.1.5)
  gera PDF a partir de **dados de pedido WooCommerce** (nome de produto, nota do pedido, campo de checkout), que podem
  ser preenchidos por um **cliente anônimo no checkout, sem `unfiltered_html`** e sem passar pelo `wp_kses_post` do
  editor — se algum desses campos permitir HTML cru (ou for interpolado sem escape no template do PDF), o mesmo
  bypass de chroot pode ser alcançável por um atacante não-autenticado, o que mudaria a classificação primária para
  **A01** (acesso quebrado de verdade: anônimo ganhando leitura de arquivo) **combinado com A06** (o componente que
  torna isso possível). **Próximo passo, antes de qualquer relato.**

## Próximo passo

1. Ler o uso do dompdf em `print-invoices-packing-slip-labels-for-woocommerce` (template do PDF, quais campos do
   pedido entram sem escape) — é o candidato real a severidade alta (A01+A06 combinados, sem gate de capability).
2. Para `pdf-generator-for-wp`: **nota de cortesia apenas** (atualizar dompdf embutido para ≥ 3.1.6) — classificação
   A06, severidade baixa (gate de `unfiltered_html`); não é achado de severidade suficiente para aviso
   coordenado/CVE por si só. O dono decide se envia.
3. Não notificar nenhum fornecedor antes de 1.

## Regra

Component-currency é publicável como higiene; alegação de exploração **não** sai sem PoC na VM e aprovação do dono —
e a severidade e a classificação OWASP/CWE que saem são as que a PoC sustenta, não as da hipótese inicial (ver
`pgfw_current_user_can_access_post`, `unfiltered_html`: dois controles que já reduziram o que parecia A01 grave para
A06 de baixo impacto, neste plugin).
