# Claude-Osint

Kit de **OSINT** (investigação com fontes abertas) em português, feito para rodar no **celular Android pelo Termux, sem root**, e também em qualquer Linux.

São 12 ferramentas num menu só. Todas funcionam sem cadastro; chaves de API gratuitas são opcionais e só acrescentam dados.

> ⚠️ **Uso ético e legal.** Use só com dados públicos e em alvos que você tem autorização para investigar: você mesmo, sua empresa, um cliente que contratou o serviço, ou para se proteger de golpes. Perseguir, expor ou assediar pessoas é crime: LGPD, Marco Civil da Internet e art. 147-A do Código Penal (perseguição). Os resultados são **indícios públicos, não provas**. Confirme sempre antes de agir.

---

## Instalação (1 comando)

### Android (Termux)

1. Instale o **Termux pelo [F-Droid](https://f-droid.org/packages/com.termux/)** ou pelo [GitHub](https://github.com/termux/termux-app/releases). A versão da Play Store é antiga e quebra a instalação de pacotes.
2. Abra o Termux e cole:

```bash
curl -fsSL https://raw.githubusercontent.com/Blairo02/Claude-Osint/main/install.sh | bash
```

3. (Recomendado) Libere o acesso aos arquivos do celular. Isso permite salvar relatórios na pasta *Download* e analisar suas fotos:

```bash
termux-setup-storage
```

4. Para abrir a ferramenta, digite:

```bash
osint
```

### Linux (Debian/Ubuntu, Fedora, Arch, WSL...)

Use o mesmo comando:

```bash
curl -fsSL https://raw.githubusercontent.com/Blairo02/Claude-Osint/main/install.sh | bash
```

O instalador faz o seguinte:

- instala Python e git, se faltarem;
- baixa o projeto para `~/Claude-Osint`;
- cria um ambiente Python isolado (`.venv`);
- instala as bibliotecas;
- cria o comando `osint`;
- baixa as bases de sites.

Rodar o comando de novo **atualiza** a instalação.

<details>
<summary>Instalação manual (sem o script)</summary>

```bash
git clone https://github.com/Blairo02/Claude-Osint.git
```

```bash
cd Claude-Osint
```

```bash
python3 -m pip install -r requirements.txt
```

```bash
python3 osint.py
```

</details>

---

## Ferramentas

| # | Ferramenta | O que faz |
|---|---|---|
| 1 | **Username** | Procura o mesmo @ em **centenas de sites** (bases WhatsMyName + Sherlock). Um filtro anti-falso-positivo verifica cada acerto. Também puxa dados públicos dos perfis encontrados (nome, bio, links e e-mails públicos), por exemplo de GitHub, GitLab, Reddit, Bluesky, Mastodon, Steam, Chess.com e Telegram. |
| 2 | **E-mail** | Valida o e-mail e mostra o provedor e se ele é descartável. Verifica a segurança do domínio (SPF/DMARC), o perfil Gravatar, commits no GitHub feitos com o e-mail e vazamentos. |
| 3 | **Telefone** | Mostra se o número é válido, o tipo (celular ou fixo), a operadora de origem, o DDD e as cidades. Gera links para WhatsApp/Telegram e buscas prontas. |
| 4 | **Vazamentos** | **Senha**: diz se já vazou, por k-anonimato (só os 5 primeiros caracteres do hash saem do aparelho), e mede a força. **E-mail**: vazamentos via XposedOrNot (e HIBP, se tiver chave). |
| 5 | **Link suspeito** | Analisa links de SMS, WhatsApp e e-mail **sem abrir no navegador** e dá uma nota de risco de 0 a 100 com os motivos. Veja os detalhes [abaixo](#o-que-o-analisador-de-links-verifica). |
| 6 | **Domínio / site** | WHOIS/RDAP (dono, criação, expiração), DNS completo, segurança de e-mail, certificado TLS, tecnologias do site, rastreadores e redes sociais. No modo completo, também subdomínios em 7 fontes passivas, IP real atrás de CDN e histórico. |
| 7 | **IP** | Localização, provedor/ASN, dono da faixa (RDAP), DNS reverso, portas e vulnerabilidades conhecidas (Shodan InternetDB), se é saída Tor, e reputação (AbuseIPDB, GreyNoise, VirusTotal). |
| 8 | **Domínios falsos** | Gera variações de uma marca: letras trocadas, homóglifos (`rn` no lugar de `m`), bitsquatting, outros TLDs etc. Mostra quais **já estão registrados** e quando foram criados. Estilo dnstwist. |
| 9 | **Wayback Machine** | Histórico de um site, **arquivos esquecidos** (backups, `.sql`, `.env`, planilhas, PDFs), subdomínios e endpoints antigos, versões antigas de uma página e "arquivar agora" para guardar prova. |
| 10 | **Metadados** | Mostra o que um arquivo revela e **limpa** antes de compartilhar. Veja os detalhes [abaixo](#metadados-o-que-é-lido). |
| 11 | **Dorks** | Buscas avançadas prontas (Google, Bing, DuckDuckGo e Yandex) para domínio, pessoa, usuário, e-mail e arquivos. Também links para Shodan, Censys, FOFA, crt.sh e PublicWWW, e busca em código público (grep.app). |
| 12 | **Brasil** | **CNPJ** (situação, sócios, endereço e telefones, consultando 3 fontes), **CEP** e CEP pelo endereço, **DDD**, **bancos**, **CPF** (validação offline e região fiscal) e **PIX copia e cola**, que mostra quem recebe *antes de pagar* e confere o CRC. **Boleto**: banco, valor, vencimento e dígitos. |

### O que o analisador de links verifica

- **Redirecionamentos e encurtadores**: segue cada salto até o destino final.
- **Imitação de ~50 marcas** (bancos, governo, lojas, apps), inclusive com letras trocadas ou acentos falsos.
- **Listas públicas de phishing**: OpenPhish, URLhaus e Phishing Army.
- **Idade** do domínio e do certificado.
- **Formulários** que pedem senha ou cartão.

### Metadados: o que é lido

| Tipo | Formatos |
|---|---|
| Fotos | JPEG, PNG, WebP, HEIC/AVIF, GIF, TIFF/RAW, PSD |
| Vídeos | MP4, MOV, 3GP |
| Áudios | MP3, M4A, FLAC, Opus/Ogg, WAV |
| Documentos | PDF, Word/Excel/PowerPoint (novos e antigos), LibreOffice, RTF |
| E-mails | `.eml` e `.msg` |
| Outros | atalhos `.lnk`, executáveis `.exe`, SQLite, SVG, HTML |

**O que ele revela:**

- GPS com link do mapa;
- aparelho e número de série;
- autor, empresa, impressora e usuário do Windows;
- datas;
- histórico de edição e de quem salvou o documento;
- texto apagado (controle de alterações);
- sinais de imagem gerada por **IA** (C2PA, prompts do Stable Diffusion e do ComfyUI);
- vídeo escondido de foto em movimento;
- dados após o fim do arquivo;
- extensão falsa (ex.: `foto.jpg.exe`);
- IP de origem de e-mails.

**Limpeza:** remove os metadados de JPEG, PNG, WebP, HEIC, MP4, MOV, PDF, Office, LibreOffice, RTF, MP3, FLAC e WAV **sem perder qualidade**. Funciona também para uma pasta inteira.

**Todos os resultados podem ser salvos como relatório** HTML + TXT + JSON. No Termux, ficam em `Download/OSINT-Relatorios`. Há também um **histórico local** de buscas e um **diagnóstico** (`osint doctor`).

---

## Uso

### Menu interativo

```bash
osint
```

### Comandos diretos

| Comando | O que faz |
|---|---|
| `osint user fulano` | busca username (`--rapido`, `--variacoes`) |
| `osint email alguem@exemplo.com` | investiga e-mail |
| `osint tel "+55 11 91234-5678"` | investiga telefone |
| `osint ip 8.8.8.8` | investiga IP (sem argumento = seu IP) |
| `osint dominio exemplo.com.br --completo` | domínio com subdomínios e histórico |
| `osint link "https://site-suspeito.xyz"` | analisa link de golpe |
| `osint typo meubanco.com.br` | domínios falsos de uma marca |
| `osint wayback exemplo.com` | histórico e arquivos esquecidos |
| `osint meta foto.jpg` | metadados (`--limpar`, `--tudo`; aceita link direto ou pasta) |
| `osint dorks pessoa "Nome Sobrenome"` | dorks (dominio, pessoa, usuario, email, arquivo) |
| `osint cnpj 00.000.000/0001-91` | também `cep`, `ddd`, `banco`, `cpf`, `pix`, `boleto` |
| `osint vazou alguem@exemplo.com` | vazamentos de e-mail |
| `osint senha` | verifica uma senha sem enviá-la |
| `osint atualizar` | atualiza programa e bases |
| `osint doctor` | diagnóstico de internet, bases e dependências |
| `osint --help` | todos os comandos |

**Opções que valem para todos os comandos:**

- `--salvar`: grava o relatório.
- `--json`: saída para scripts. Por exemplo, `osint ip 1.1.1.1 --json | jq .`

---

## Chaves de API (opcionais e gratuitas)

Para configurar, abra **Menu → c (Configurações)** ou use `osint config --chave virustotal=SUA_CHAVE`. As chaves ficam só no seu aparelho, em `~/.claude-osint/config.json` (permissão 600).

| Serviço | O que adiciona | Plano |
|---|---|---|
| [VirusTotal](https://www.virustotal.com/gui/join-us) | reputação de links, domínios, IPs e arquivos | grátis |
| [AbuseIPDB](https://www.abuseipdb.com/register) | denúncias de ataques vindos de um IP | grátis |
| [urlscan.io](https://urlscan.io/user/signup) | escaneia o link em sandbox, com print da página | grátis |
| [GitHub token](https://github.com/settings/tokens) | mais consultas ao GitHub | grátis |
| [Have I Been Pwned](https://haveibeenpwned.com/API/Key) | vazamentos por e-mail na base HIBP | pago |

Também dá para usar variáveis de ambiente: `OSINT_VIRUSTOTAL_KEY`, `OSINT_ABUSEIPDB_KEY`, `OSINT_URLSCAN_KEY`, `OSINT_GITHUB_KEY` e `OSINT_HIBP_KEY`.

---

## Privacidade: o que sai do seu aparelho

- **Metadados**: a análise é 100% local. Só há consulta externa se você pedir:
  - o endereço do GPS (OpenStreetMap);
  - o hash no VirusTotal.
- **Senha**: nunca é enviada. Só os 5 primeiros caracteres do hash SHA-1 saem do aparelho (k-anonimato).
- **Link suspeito**: o link é acessado pelo programa, não pelo navegador. Scripts não são executados. O urlscan.io só é usado se você configurar a chave, e o envio é marcado como **não listado** (unlisted).
- **Histórico**: fica só no aparelho. Para desligar, vá em Configurações. Para apagar, use `osint historico --limpar`.

---

## Atualizar e desinstalar

Para atualizar:

```bash
osint atualizar
```

Para desinstalar:

```bash
rm -rf ~/Claude-Osint ~/.claude-osint "$PREFIX/bin/osint" "$PREFIX/bin/claude-osint"
```

No Linux, o comando fica em `~/.local/bin/osint` em vez de `$PREFIX/bin`.

---

## Problemas comuns

| Problema | Solução |
|---|---|
| `curl: command not found` | Termux: `pkg install curl`. Linux: `sudo apt install curl` (ou o equivalente da sua distribuição) |
| `pkg` falha ou fica lento no Termux | `termux-change-repo` (escolha outro espelho) e `pkg update` |
| Relatório não aparece na pasta Download | rode `termux-setup-storage` e permita o acesso |
| Links não abrem no navegador | `pkg install termux-tools` (já vem na maioria das instalações) |
| Muitos "não encontrado" ou erros de rede | `osint doctor` mostra quais serviços estão acessíveis; teste no Wi-Fi |
| Username com resultados estranhos | `osint calibrar` testa todos os sites e desativa os que dão falso positivo |
| `externally-managed-environment` no Linux | o instalador já usa ambiente isolado; se falhar, `sudo apt install python3-venv` |

---

## Desenvolvimento

Requisitos: Python 3.8+ e as bibliotecas `requests`, `rich`, `phonenumbers` e `pypdf`. Os testes rodam offline:

```bash
python3 -m unittest discover -s tests -v
```

Estrutura:

```
osintkit/
  cli.py          menu e comandos
  core/           rede, interface, relatórios, histórico, DNS, RDAP, bases
  modules/        uma ferramenta por arquivo
  meta/           leitores de metadados (EXIF, XMP, IPTC, ISO-BMFF, PDF, OLE2, OOXML...)
  data/           marcas, DDDs, tecnologias, sufixos de domínio
```

---

## Créditos e licenças

- Código: **MIT** (veja [LICENSE](LICENSE)).
- Bases baixadas na instalação, com as licenças dos autores:
  - [WhatsMyName](https://github.com/WebBreacher/WhatsMyName): CC BY-SA 4.0;
  - [Sherlock](https://github.com/sherlock-project/sherlock): MIT;
  - [Public Suffix List](https://publicsuffix.org/): MPL 2.0;
  - [disposable-email-domains](https://github.com/disposable-email-domains/disposable-email-domains): CC0.
- Serviços públicos consultados:
  - DNS, certificados e domínios: Google DNS, crt.sh, RDAP;
  - endereços e Brasil: OpenStreetMap/Nominatim, BrasilAPI, ViaCEP, CNPJ.ws, ReceitaWS;
  - IPs: ip-api, ipwho.is, Shodan InternetDB;
  - vazamentos: Have I Been Pwned (Pwned Passwords), XposedOrNot;
  - phishing e malware: OpenPhish, URLhaus, Phishing Army;
  - arquivo da internet: Wayback Machine.

  Respeite os termos de uso de cada um.
