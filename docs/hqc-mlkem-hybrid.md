# Troca de Chaves Híbrida Pós-Quântica no SSH-2 (`ML-KEM || HQC`)

## 1. Fundamentação Teórica e Padronização

A diversidade criptográfica adotada inspira-se na discussão de trabalhos futuros em [Schwabe, Stebila & Wiggers (2021/2024, ePrint 2021/779)](https://eprint.iacr.org/2021/779) (KEMTLS-PDK), que observa que usar KEMs com hipóteses criptográficas distintas preserva a confidencialidade caso uma delas seja quebrada. Enquanto aquele trabalho combina um KEM efêmero com um KEM estático do servidor para autenticação, esta implementação aplica a ideia diretamente na troca de chaves **efêmera (KEX)** do SSH-2: combinando **ML-KEM** (reticulados — FIPS 203) com **HQC** (códigos corretores de erros — selecionado pelo NIST em março de 2025 para o futuro FIPS 207, [NIST IR 8545](https://csrc.nist.gov/pubs/ir/8545/final)), o KEX mantém confidencialidade e *forward secrecy* contra atacantes quânticos enquanto ao menos um dos problemas matemáticos resistir.

> **Escopo de segurança:** A proteção puramente pós-quântica aplica-se **exclusivamente à troca de chaves (KEX)**. A autenticação do servidor permanece clássica nesta branch (ex.: `ssh-ed25519`), protegendo contra ataques passivos (*harvest now, decrypt later*), mas não contra personificação por atacante quântico ativo — escopo tratado nas branches de autenticação PQ do repositório.

Referências consideradas (dezembro de 2026):

- **Baseline PQ/T no SSH-2:** [RFC 10042](https://www.rfc-editor.org/info/rfc10042/) (Informational, agosto/2026), que especifica `mlkem768x25519-sha256` e outros métodos híbridos PQ/T para SSH, calculando `K = HASH(K_PQ || K_CL)` sobre arrays de bytes de tamanho fixo e serializando `K` como SSH `string` no hash de troca.
- **Híbridos `HQC + ML-KEM` no IETF:** [draft-preussmattsson-tls-hqckem-03](https://datatracker.ietf.org/doc/draft-preussmattsson-tls-hqckem/) (*work in progress*, outubro/2026), escrito para **TLS 1.3** (não SSH) e usado aqui como referência de desenho. Define híbridos PQ/PQ para os níveis 3 e 5 na ordem `HQC || ML-KEM` com base no FIPS 203 e na [especificação HQC de 12/10/2026](https://pqc-hqc.org/doc/hqc_specifications_2026_10_12.pdf). A ordem **`ML-KEM || HQC`** e o nível 1 (`mlkem512hqc1-sha256`) são **extensões experimentais** deste projeto, não definidos em RFCs ou drafts do IETF.

> **Nota sobre revisões do HQC:** A biblioteca `shurlinet/go-hqc v0.1.1` implementa a referência HQC v5.0.0 (mesmos tamanhos de chave pública, *ciphertext* e segredo compartilhado da [especificação de 12/10/2026](https://pqc-hqc.org/doc/hqc_specifications_2026_10_12.pdf)), mas trata-se de uma implementação **pré-FIPS 207 sem auditoria de segurança externa formal**, cujos parâmetros e API podem mudar quando o FIPS 207 for publicado.

## 2. Decisões de Arquitetura e Stack

### 2.1. Bibliotecas em Go Puro (`CGO_ENABLED=0`)

Por restrição do projeto contra o uso de CGo (`liboqs-go` descartada), adotou-se uma stack **100% `CGO_ENABLED=0`**:

- **ML-KEM-512 / 768 / 1024:** [`github.com/cloudflare/circl`](https://github.com/cloudflare/circl) (`v1.6.5`, licença BSD-3-Clause), que cobre os três níveis via interface `kem.Scheme` (a stdlib `crypto/mlkem` não implementa `ML-KEM-512`) e realiza a validação de coeficientes `< q = 3329` (FIPS 203 §7.2) no `UnmarshalBinaryPublicKey`.
- **HQC-128 / 192 / 256:** [`github.com/shurlinet/go-hqc`](https://github.com/shurlinet/go-hqc) (`v0.1.1`, licença MIT), implementação em Go puro sem dependências externas (usa `crypto/sha3` e `crypto/subtle` da stdlib Go 1.26), com transformada Fujisaki-Okamoto em tempo constante e limpeza explícita de segredos via `Destroy()`. *(O `cloudflare/circl` ainda não implementa HQC — [issue #539](https://github.com/cloudflare/circl/issues/539) — e o `katzenpost/hpqc` adota licença `AGPL-3.0`.)*

### 2.2. Métodos Implementados

Adotou-se a ordem **`ML-KEM || HQC`** (algoritmo padronizado pelo NIST como primário e HQC como reserva) e hash escalado conforme a categoria NIST:

| Método KEX (`x-crypto/ssh`) | Categoria NIST | KEMs (`circl` + `go-hqc`) | Hash | Cliente (`pk`) | Servidor (`ct`) | Total na rede |
| :--- | :---: | :--- | :---: | :---: | :---: | :---: |
| `mlkem512hqc1-sha256` *(experimental)* | 1 | `ML-KEM-512` + `HQC-128` | SHA-256 | 3.041 B | 5.201 B | 8.242 B |
| `mlkem768hqc3-sha384` | 3 | `ML-KEM-768` + `HQC-192` | SHA-384 | 5.698 B | 10.066 B | 15.764 B |
| `mlkem1024hqc5-sha512` | 5 | `ML-KEM-1024` + `HQC-256` | SHA-512 | 8.805 B | 15.989 B | 24.794 B |

---

## 3. Como a Implementação Funciona

A troca de chaves foi implementada de forma modular em `x-crypto/ssh/pq_hybrid.go` por meio da struct `pqHybridKex` (que aceita $N$ primitivos KEM via interface interna) implementando `kexAlgorithm`:

1. **Cliente (`Client`):** Para cada KEM do perfil, gera um par de chaves efêmero e concatena as chaves públicas (`pk_MLKEM || pk_HQC`) em uma única mensagem `kexECDHInitMsg` (tipo 30).
2. **Servidor (`Server`):** Valida o comprimento exato do payload antes do fatiamento, faz o parse de cada chave pública (rejeitando chaves `ML-KEM` com coeficientes $\ge q = 3329$ conforme FIPS 203 §7.2), executa o encapsulamento e devolve os textos cifrados concatenados (`ct_MLKEM || ct_HQC`) na `kexECDHReplyMsg` (tipo 31) junto com a assinatura de host.
3. **Derivação de `K` e `H`:** O cliente valida e fatia os textos cifrados, executa o decapsulamento e ambos os lados combinam os segredos individuais via `combinePQHybridSecrets` (`Hash(ss_1 || ... || ss_n)`), serializam `K` como SSH `string` (conforme RFC 10042) e calculam o *exchange hash* `H` sobre todo o transcrito do handshake.
4. **Concorrência, limpeza e gancho da Issue #5:** As execuções são *stateless* por chamada (sem estado mutável compartilhado em `kexAlgoMap`), chaves de decapsulamento HQC são zeradas via `defer dk.Destroy()` e segredos temporários via `clear(...)`. Os segredos individuais são coletados em `sharedSecrets [][]byte` antes do hash, documentando o ponto de extensão para a Issue #5 (*rekeying* em sessões longas ou *session resumption / PSK*) sem alterar `handshake.go` ou `transport.go`.

**Demais alterações no repositório:**

- `x-crypto/ssh/common.go` e `kex.go`: exportadas as constantes `KeyExchangeMLKEM512HQC1`, `KeyExchangeMLKEM768HQC3` e `KeyExchangeMLKEM1024HQC5`, registradas em `supportedKexAlgos` e `kexAlgoMap` (fora do modo `fips140.Enabled()`, mantendo `defaultKexAlgos` intacto).
- `Dockerfile` e `install_and_run.sh`: ambiente leve em **100% `CGO_ENABLED=0`** com Go 1.26.0 e `benchstat` (sem compilador C ou dependências nativas).
- `app-teste/` e `x-crypto/ssh/pq_hybrid_test.go`: flag `-kex` no cliente/servidor de teste, suíte unitária completa e microbenchmarks isolados (`BenchmarkPQPrimitives`).

---

## 4. Validação e Resultados

### 4.1. Testes Funcionais e Segurança de Entrada (`CGO_ENABLED=0`)

- **`go test -v -run "TestKexes|TestPQHybrid" ./ssh`:** Todos os testes passaram com `CGO_ENABLED=0` verificado em runtime, validando os tamanhos esperados (`HQC-128`: 2241/4433 B; `HQC-192`: 4514/8978 B; `HQC-256`: 7237/14421 B), a rejeição de payloads com tamanho inválido (`TestPQHybridKexPayloadLengthValidation`), a rejeição de chaves `ML-KEM` com tamanho válido mas coeficientes $\ge q = 3329$ (`TestPQHybridMLKEMInvalidEncapsulationKey`, FIPS 203 §7.2) e o handshake concorrente (`TestKexes`).
- **Teste ponta a ponta (Docker):** Conexão `sshclient` ↔ `sshserver` com `KEX_ALGO=mlkem768hqc3-sha384` validada com `SSH_DEBUG=1` (`KEX negociado: mlkem768hqc3-sha384`, `session ID (H)` de 48 bytes / SHA-384).

### 4.2. Benchmark Comparativo de KEX (`BenchmarkKexes`, 10 amostras via `benchstat`)

Ambiente: GitHub Codespace (`linux/amd64`, AMD EPYC 7763, 2 vCPUs, Go 1.26.0, `CGO_ENABLED=0`, `-benchtime=500ms -count=10`).

| Algoritmo KEX | Mediana (`sec/op`) | vs. `mlkem768x25519` | Payload (C + S) | Memória (`B/op`) | Alocações |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `curve25519-sha256` *(clássico)* | 0,61 ms ± 6% | 0,75× | 64 B | 11,86 KiB | 182 |
| `mlkem768x25519-sha256` *(baseline, Go stdlib)* | 0,81 ms ± 6% | **1,0×** | 2.336 B | 38,52 KiB | 194 |
| `mlkem512hqc1-sha256` *(Nível 1, Go puro)* | **21,65 ms ± 8%** | 26,7× | 8.242 B | 324,9 KiB | 315 |
| `mlkem768hqc3-sha384` *(Nível 3, Go puro)* | **59,43 ms ± 10%** | 73,4× | 15.764 B | 660,1 KiB | 320 |
| `mlkem1024hqc5-sha512` *(Nível 5, Go puro)* | **107,7 ms ± 11%** | 133,0× | 24.794 B | 1,019 MiB | 321 |

*(Apenas como referência histórica de ordem de grandeza em SSH clássico, sem equivalência de segurança NIST: no mesmo ambiente, `diffie-hellman-group14-sha256` (~112 bits clássicos) registrou 14,70 ms ± 4% e `diffie-hellman-group16-sha512` registrou 101,0 ms ± 10%.)*

### 4.3. Microbenchmark de Primitivos Isolados (`BenchmarkPQPrimitives`, 10 amostras via `benchstat`)

| Primitivo (Implementação, `CGO_ENABLED=0`) | `KeyGen` | `Encap` (Servidor) | `Decap` (Cliente) | Ciclo Total |
| :--- | :---: | :---: | :---: | :---: |
| `ML-KEM-512` (`cloudflare/circl`) | 21,59 µs ± 17% | 13,05 µs ± 3% | 17,86 µs ± 6% | 52,50 µs |
| `ML-KEM-768` (`cloudflare/circl`) | 37,52 µs ± 13% | 17,70 µs ± 11% | 24,08 µs ± 10% | **79,30 µs** |
| `ML-KEM-1024` (`cloudflare/circl`) | 53,27 µs ± 11% | 22,80 µs ± 6% | 31,44 µs ± 3% | 107,51 µs |
| `ML-KEM-768` (`crypto/mlkem` Go stdlib) | 72,88 µs ± 8% | 55,45 µs ± 4% | 77,93 µs ± 4% | **206,26 µs** |
| `ML-KEM-1024` (`crypto/mlkem` Go stdlib) | 112,1 µs ± 14% | 80,80 µs ± 2% | 119,6 µs ± 14% | 312,50 µs |
| `HQC-128` (`shurlinet/go-hqc`, Go puro) | 5,52 ms ± 5% | 5,46 ms ± 6% | 8,80 ms ± 6% | **19,78 ms** |
| `HQC-192` (`shurlinet/go-hqc`, Go puro) | 16,90 ms ± 3% | 16,70 ms ± 4% | 26,28 ms ± 5% | **59,88 ms** |
| `HQC-256` (`shurlinet/go-hqc`, Go puro) | 29,70 ms ± 22% | 30,06 ms ± 11% | 46,63 ms ± 7% | **106,39 ms** |

> **Notas metodológicas:** (1) Todos os benchmarks executaram em `CGO_ENABLED=0` (toda a memória alocada é contabilizada em `B/op`); (2) o baseline `mlkem768x25519-sha256` usa `crypto/mlkem` (stdlib Go), enquanto os híbridos `ML-KEM || HQC` usam `circl` + `go-hqc`; (3) `BenchmarkKexes` executa sobre `memPipe()` em memória (latência de rede zero) em ambiente virtualizado (2 vCPUs).

### 4.4. Conclusões e Limitações

1. **Isolamento do custo de CPU:** Em Go puro (`CGO_ENABLED=0`), o `ML-KEM-768` do `circl` (`79,3 µs`) é ~2,6× mais rápido que o `crypto/mlkem` da stdlib (`206,3 µs`). **91% a 99% da latência** dos híbridos vem do **HQC em Go puro** (`shurlinet/go-hqc`), sem aceleração SIMD/AVX2, com o **cliente** (`KeyGen + Decap`) concentrando **~72%** do tempo de CPU e o servidor (`Encap`) ~28%.
2. **Ordem de grandeza vs. SSH clássico:** O custo em Go puro (`21,7 ms` no Nível 1; `59,4 ms` no Nível 3; `107,7 ms` no Nível 5) fica acima do `group14` (`14,7 ms`) e, no Nível 5, na mesma ordem de grandeza do `group16` (`101,0 ms`). Como o KEX incide apenas na abertura da sessão, o custo permanece aceitável para SSH interativo, eliminando a dependência de CGo.
3. **Custo de rede (trabalho futuro):** No Nível 5, o servidor envia `15.989 B` (~15,6 KiB) no `kexECDHReplyMsg` — acima da janela inicial típica do TCP (IW10 ≈ 14,6 KiB), podendo exigir **1 RTT extra** em redes reais. Medições em rede emulada com latência e perda (ex.: `tc netem`) e em máquina física dedicada (fora de VM compartilhada) ficam como próximo passo experimental.
4. **Subsídio para a Issue #5 (*batch* de KEX):** Em Go puro, cada execução de Nível 3 custa ~59 ms, ~660 KiB de memória e ~15,4 KiB na rede; empilhar $N$ execuções no handshake inicial escala linearmente em CPU, memória e tráfego, além de exigir análise do impacto em *forward secrecy* caso segredos pré-gerados permaneçam em memória.