# Troca de Chaves Híbrida Puramente Pós-Quântica no SSH-2 (`ML-KEM || HQC`)

## 1. Fundamentação Teórica e Padronização

A diversidade criptográfica adotada inspira-se na discussão de trabalhos futuros em [Schwabe, Stebila & Wiggers (2021/2024, ePrint 2021/779)](https://eprint.iacr.org/2021/779) (KEMTLS-PDK), que observa que usar KEMs com hipóteses criptográficas distintas preserva a confidencialidade caso uma delas seja quebrada. Enquanto aquele trabalho combina um KEM efêmero com um KEM estático do servidor para autenticação, esta implementação aplica a ideia diretamente na troca de chaves **efêmera** do SSH-2: combinando **ML-KEM** (reticulados — FIPS 203) com **HQC** (códigos corretores de erros — selecionado pelo NIST em março de 2025 para o futuro FIPS 207, [NIST IR 8545](https://csrc.nist.gov/pubs/ir/8545/final)), a sessão mantém confidencialidade e *forward secrecy* contra atacantes quânticos enquanto ao menos um dos problemas matemáticos resistir.

Referências consideradas (dezembro de 2026):

* **Baseline PQ/T no SSH-2:** [RFC 10042](https://www.rfc-editor.org/info/rfc10042/) (Informational, agosto/2026), que especifica `mlkem768x25519-sha256` e outros métodos híbridos PQ/T para SSH, calculando `K = HASH(K_PQ || K_CL)` sobre arrays de bytes de tamanho fixo e serializando `K` como SSH `string` no hash de troca.
* **Híbridos `HQC + ML-KEM` no IETF:** [draft-preussmattsson-tls-hqckem-03](https://datatracker.ietf.org/doc/draft-preussmattsson-tls-hqckem/) (*work in progress*, outubro/2026), escrito para TLS 1.3 e usado aqui como referência de desenho. Define híbridos PQ/PQ para os níveis 3 e 5 com base no FIPS 203 e na [especificação HQC](https://pqc-hqc.org/doc/hqc_specifications_2026_10_12.pdf). O nível 1 (`mlkem512hqc1-sha256`) foi adicionado como extensão experimental deste projeto para cobrir as três categorias NIST.

> **Nota:** Os parâmetros HQC seguem a [especificação HQC de 12/10/2026](https://pqc-hqc.org/doc/hqc_specifications_2026_10_12.pdf) e podem mudar quando o FIPS 207 for publicado.

## 2. Decisões de Arquitetura e Stack

### 2.1. Biblioteca Criptográfica (`liboqs-go v0.16.0`)

A stdlib do Go (`crypto/mlkem`) não implementa HQC nem `ML-KEM-512`, o `cloudflare/circl` (`v1.6.5`) não suporta HQC ([issue #539](https://github.com/cloudflare/circl/issues/539)), e o `katzenpost/hpqc` é experimental sob licença `AGPL-3.0`. Adotou-se **`github.com/open-quantum-safe/liboqs-go v0.16.0`** vinculada à **`liboqs v0.16.0`** (spec HQC `2025-08-22` — [OQS HQC](https://openquantumsafe.org/liboqs/algorithms/kem/hqc.html)) via `CGO_ENABLED=1` para ambos os algoritmos, garantindo uniformidade e comparação justa nos benchmarks.

### 2.2. Métodos Implementados

Adotou-se a ordem **`ML-KEM || HQC`** (algoritmo padronizado como primário e HQC como reserva) e hash escalado conforme a categoria NIST:

| Método KEX (`x-crypto/ssh`) | Categoria NIST | KEMs (`liboqs v0.16.0`) | Hash | Cliente (`pk`) | Servidor (`ct`) | Total na rede |
| :--- | :---: | :--- | :---: | :---: | :---: | :---: |
| `mlkem512hqc1-sha256` | 1 | `ML-KEM-512` + `HQC-1` | SHA-256 | 3.041 B | 5.201 B | 8.242 B |
| `mlkem768hqc3-sha384` | 3 | `ML-KEM-768` + `HQC-3` | SHA-384 | 5.698 B | 10.066 B | 15.764 B |
| `mlkem1024hqc5-sha512` | 5 | `ML-KEM-1024` + `HQC-5` | SHA-512 | 8.805 B | 15.989 B | 24.794 B |

---

## 3. Como a Implementação Funciona

A troca de chaves foi implementada de forma modular em `x-crypto/ssh/pq_hybrid.go` por meio da struct `pqHybridKex{kems []string, hashFunc crypto.Hash}`, que implementa a interface `kexAlgorithm` do SSH para $N$ KEMs em sequência:

1. **Cliente (`Client`):** Para cada algoritmo em `kems`, instancia um objeto `oqs.KeyEncapsulation` local, gera o par de chaves e concatena todas as chaves públicas (`pk_MLKEM || pk_HQC`) em uma única mensagem `kexECDHInitMsg` (tipo 30).
2. **Servidor (`Server`):** Recebe o payload, valida o tamanho exato em bytes, fatia nas chaves individuais e executa `EncapSecret` em cada KEM. Concatena os textos cifrados (`ct_MLKEM || ct_HQC`) e envia de volta na `kexECDHReplyMsg` (tipo 31) junto com a assinatura de host.
3. **Derivação de `K` e `H`:** O cliente valida e fatia os textos cifrados e executa `DecapSecret` em cada KEM. Ambos os lados combinam os segredos individuais via `combinePQHybridSecrets` (`Hash(ss_1 || ... || ss_n)`), serializam `K` como SSH `string` (padrão RFC 10042) e calculam o *exchange hash* `H` sobre todo o transcrito do handshake.
4. **Concorrência, limpeza e gancho da Issue #5:** Instâncias `oqs` são locais por chamada (evitando *data races*) com `defer kem.Clean()` para liberar memória C, e slices de segredos temporários são zerados com `clear(...)`. Os segredos individuais são coletados em `sharedSecrets [][]byte` antes do hash, documentando o ponto de extensão para a Issue #5 (*rekeying* em sessões longas) sem alterar `handshake.go` ou `transport.go`.

**Demais alterações no repositório:**

* `x-crypto/ssh/common.go` e `kex.go`: exportadas as constantes `KeyExchangeMLKEM512HQC1`, `KeyExchangeMLKEM768HQC3` e `KeyExchangeMLKEM1024HQC5`, registradas em `supportedKexAlgos` e `kexAlgoMap` (fora do modo `fips140.Enabled()`, mantendo `defaultKexAlgos` intacto).
* `Dockerfile` e `install_and_run.sh`: instalação do Go 1.26.0, compilação da `liboqs v0.16.0` e geração do `liboqs-go.pc` movidos e documentados no `Dockerfile`.
* `app-teste/` e `x-crypto/ssh/pq_hybrid_test.go`: adicionada flag `-kex` no cliente/servidor de teste e suíte unitária validando tamanhos, registro, payloads inválidos e handshake completo.

---

## 4. Validação e Resultados

### 4.1. Testes Funcionais e Concorrência

* **`go test -v -race -run "TestKexes|TestPQHybrid" ./ssh`:** Todos os testes passaram sem *data races*, confirmando em runtime os tamanhos da spec `2025-08-22` (`HQC-1`: 2241/4433 B; `HQC-3`: 4514/8978 B; `HQC-5`: 7237/14421 B).
* **Teste ponta a ponta (Docker):** Conexão `sshclient` ↔ `sshserver` com `KEX_ALGO=mlkem768hqc3-sha384` validada com `SSH_DEBUG=1` (`KEX negociado: mlkem768hqc3-sha384`, `session ID (H)` de 48 bytes / SHA-384).

### 4.2. Benchmark Comparativo (`BenchmarkKexes -benchmem`)

Ambiente: GitHub Codespace (`linux/amd64`, AMD EPYC 7763, 2 vCPUs, Go 1.26.0, `liboqs v0.16.0`).

| Algoritmo KEX | Latência média | vs. `mlkem768x25519` | Payload (C + S) | Memória Go (`B/op`) | Alocações |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `curve25519-sha256` *(clássico)* | 0,57 ms | 0,66× | 64 B | 12,1 KB | 182 |
| `mlkem768x25519-sha256` *(baseline)* | 0,86 ms | **1,0×** | 2.336 B | 39,4 KB | 194 |
| `mlkem512hqc1-sha256` *(Nível 1)* | **9,23 ms** | 10,8× | 8.242 B | 58,4 KB | 181 |
| `mlkem768hqc3-sha384` *(Nível 3)* | **25,34 ms** | 29,6× | 15.764 B | 100,6 KB | 181 |
| `mlkem1024hqc5-sha512` *(Nível 5)* | **76,30 ms** | 89,2× | 24.794 B | 130,6 KB | 180 |
| `diffie-hellman-group14-sha256` *(ref.)* | 15,38 ms | 18,0× | ~512 B | 65,4 KB | 263 |
| `diffie-hellman-group16-sha512` *(ref.)* | 98,93 ms | 115,6× | ~1.024 B | 120,9 KB | 263 |

> **Nota metodológica:** `B/op` contabiliza apenas alocações na heap do Go (não mede a heap C interna da `liboqs`), e as medições foram executadas em VM (2 vCPUs).

### 4.3. Conclusões

1. **Custo prático aceitável no SSH:** Embora `mlkem768hqc3-sha384` seja ~30× mais lento que `mlkem768x25519-sha256` devido à decodificação de códigos do HQC, a latência absoluta (9,2 ms no Nível 1; 25,3 ms no Nível 3) ocorre apenas no handshake inicial — permanecendo comparável ou inferior a Diffie-Hellman clássico medido no mesmo benchmark (`group14`: 15,4 ms; `group16`: 98,9 ms).
2. **Subsídio para a Issue #5 (*batch* de KEX):** Como cada execução de Nível 3 custa ~25,3 ms e ~15,4 KB na rede, empilhar $N$ execuções no handshake inicial escala linearmente em latência e tráfego, além de exigir avaliação do impacto em *forward secrecy* caso segredos pré-gerados permaneçam em memória.
