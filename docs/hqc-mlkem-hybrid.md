# Troca de Chaves Híbrida Pós-Quântica no SSH-2 (`ML-KEM || HQC`)

## 1. Fundamentação Teórica e Padronização

A diversidade criptográfica adotada inspira-se na discussão de trabalhos futuros em [Schwabe, Stebila & Wiggers (2021/2024, ePrint 2021/779)](https://eprint.iacr.org/2021/779) (KEMTLS-PDK), que observa que usar KEMs com hipóteses criptográficas distintas preserva a confidencialidade caso uma delas seja quebrada. Enquanto aquele trabalho combina um KEM efêmero com um KEM estático do servidor para autenticação, esta implementação aplica a ideia diretamente na troca de chaves **efêmera (KEX)** do SSH-2: combinando **ML-KEM** (reticulados — FIPS 203) com **HQC** (códigos corretores de erros — selecionado pelo NIST em março de 2025 para o futuro FIPS 207, [NIST IR 8545](https://csrc.nist.gov/pubs/ir/8545/final)), o KEX mantém confidencialidade e *forward secrecy* contra atacantes quânticos enquanto ao menos um dos problemas matemáticos resistir.

> **Escopo de segurança:** A proteção puramente pós-quântica aplica-se **exclusivamente à troca de chaves (KEX)**. A autenticação do servidor permanece clássica nesta branch (ex.: `ssh-ed25519`), protegendo contra ataques passivos (*harvest now, decrypt later*), mas não contra personificação por atacante quântico ativo — escopo tratado nas branches de autenticação PQ do repositório.

Referências consideradas (dezembro de 2026):

- **Baseline PQ/T no SSH-2:** [RFC 10042](https://www.rfc-editor.org/info/rfc10042/) (Informational, agosto/2026), que especifica `mlkem768x25519-sha256` e outros métodos híbridos PQ/T para SSH, calculando `K = HASH(K_PQ || K_CL)` sobre arrays de bytes de tamanho fixo e serializando `K` como SSH `string` no hash de troca.
- **Híbridos `HQC + ML-KEM` no IETF:** [draft-preussmattsson-tls-hqckem-03](https://datatracker.ietf.org/doc/draft-preussmattsson-tls-hqckem/) (*work in progress*, outubro/2026), escrito para **TLS 1.3** (não SSH) e usado aqui como referência de desenho. Define híbridos PQ/PQ para os níveis 3 e 5 na ordem `HQC || ML-KEM` com base no FIPS 203 e na [especificação HQC de 12/10/2026](https://pqc-hqc.org/doc/hqc_specifications_2026_10_12.pdf). A ordem **`ML-KEM || HQC`** e o nível 1 (`mlkem512hqc1-sha256`) são **extensões experimentais** deste projeto, não definidos em RFCs ou drafts do IETF.

> **Nota sobre revisões do HQC:** A `liboqs v0.16.0` implementa a especificação HQC de **22/08/2025** ([OQS HQC](https://openquantumsafe.org/liboqs/algorithms/kem/hqc.html)). Embora os tamanhos de chave pública, *ciphertext* e segredo compartilhado coincidam exatamente com a [especificação de 12/10/2026](https://pqc-hqc.org/doc/hqc_specifications_2026_10_12.pdf), podem existir diferenças internas entre revisões e os parâmetros podem mudar quando o FIPS 207 for publicado.

## 2. Decisões de Arquitetura e Stack

### 2.1. Biblioteca Criptográfica (`liboqs-go v0.16.0`)

A stdlib do Go (`crypto/mlkem`) não implementa HQC nem `ML-KEM-512`, o `cloudflare/circl` (`v1.6.5`) não suporta HQC ([issue #539](https://github.com/cloudflare/circl/issues/539)), e o `katzenpost/hpqc` é experimental sob licença `AGPL-3.0`. Adotou-se **`github.com/open-quantum-safe/liboqs-go v0.16.0`** vinculada à **`liboqs v0.16.0`** via `CGO_ENABLED=1` para ambos os algoritmos (`ML-KEM` e `HQC`) nos três novos híbridos.

### 2.2. Métodos Implementados

Adotou-se a ordem **`ML-KEM || HQC`** (algoritmo padronizado pelo NIST como primário e HQC como reserva) e hash escalado conforme a categoria NIST:

| Método KEX (`x-crypto/ssh`) | Categoria NIST | KEMs (`liboqs v0.16.0`) | Hash | Cliente (`pk`) | Servidor (`ct`) | Total na rede |
| :--- | :---: | :--- | :---: | :---: | :---: | :---: |
| `mlkem512hqc1-sha256` *(experimental)* | 1 | `ML-KEM-512` + `HQC-1` | SHA-256 | 3.041 B | 5.201 B | 8.242 B |
| `mlkem768hqc3-sha384` | 3 | `ML-KEM-768` + `HQC-3` | SHA-384 | 5.698 B | 10.066 B | 15.764 B |
| `mlkem1024hqc5-sha512` | 5 | `ML-KEM-1024` + `HQC-5` | SHA-512 | 8.805 B | 15.989 B | 24.794 B |

---

## 3. Como a Implementação Funciona

A troca de chaves foi implementada de forma modular em `x-crypto/ssh/pq_hybrid.go` por meio da struct `pqHybridKex{kems []string, hashFunc crypto.Hash}`, que implementa a interface `kexAlgorithm` do SSH para $N$ KEMs em sequência:

1. **Cliente (`Client`):** Para cada algoritmo em `kems`, instancia um objeto `oqs.KeyEncapsulation` local, gera o par de chaves e concatena todas as chaves públicas (`pk_MLKEM || pk_HQC`) em uma única mensagem `kexECDHInitMsg` (tipo 30).
2. **Servidor (`Server`):** Recebe o payload, valida o tamanho exato em bytes, fatia nas chaves individuais e executa `EncapSecret` em cada KEM (que também rejeita chaves ML-KEM fora da faixa modular do FIPS 203 §7.2). Concatena os textos cifrados (`ct_MLKEM || ct_HQC`) e envia de volta na `kexECDHReplyMsg` (tipo 31) junto com a assinatura de host.
3. **Derivação de `K` e `H`:** O cliente valida e fatia os textos cifrados e executa `DecapSecret` em cada KEM. Ambos os lados combinam os segredos individuais via `combinePQHybridSecrets` (`Hash(ss_1 || ... || ss_n)`), serializam `K` como SSH `string` (conforme RFC 10042) e calculam o *exchange hash* `H` sobre todo o transcrito do handshake.
4. **Concorrência, limpeza e gancho da Issue #5:** Instâncias `oqs` são locais por chamada (evitando *data races*) com `defer kem.Clean()` para liberar memória C, e slices de segredos temporários são zerados com `clear(...)`. Os segredos individuais são coletados em `sharedSecrets [][]byte` antes do hash, documentando o ponto de extensão para a Issue #5 (*rekeying* em sessões longas ou *session resumption / PSK*) sem alterar `handshake.go` ou `transport.go`.

**Demais alterações no repositório:**

- `x-crypto/ssh/common.go` e `kex.go`: exportadas as constantes `KeyExchangeMLKEM512HQC1`, `KeyExchangeMLKEM768HQC3` e `KeyExchangeMLKEM1024HQC5`, registradas em `supportedKexAlgos` e `kexAlgoMap` (fora do modo `fips140.Enabled()`, mantendo `defaultKexAlgos` intacto).
- `Dockerfile` e `install_and_run.sh`: Go 1.26.0, compilação da `liboqs v0.16.0` em modo `Release` (`-DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON`), geração de `/usr/local/lib/pkgconfig/liboqs-go.pc` e instalação do `benchstat` movidos e documentados no `Dockerfile`.
- `app-teste/` e `x-crypto/ssh/pq_hybrid_test.go`: adicionada flag `-kex` no cliente/servidor de teste, suíte unitária (tamanhos, registro, payloads inválidos, validação FIPS 203 §7.2 e handshake completo) e microbenchmarks isolados de primitivos.

---

## 4. Validação e Resultados

### 4.1. Build, Testes Funcionais e Segurança de Entrada

- **Configuração de build (`oqsconfig.h`):** `liboqs v0.16.0` compilada em modo `Release` (`-O3`). `ML-KEM` compilou com backend otimizado `x86_64` (`OQS_ENABLE_KEM_ml_kem_*_x86_64`); `HQC` compilou em implementação C portável (`OQS_USE_AVX2_INSTRUCTIONS` e `OQS_USE_AVX512_INSTRUCTIONS` desabilitadas).
- **`go test -v -race -run "TestKexes|TestPQHybrid" ./ssh`:** Todos os testes passaram sem *data races*, validando em runtime os tamanhos da spec `2025-08-22` (`HQC-1`: 2241/4433 B; `HQC-3`: 4514/8978 B; `HQC-5`: 7237/14421 B), a rejeição de payloads com tamanho inválido (`TestPQHybridKexPayloadLengthValidation`) e a rejeição de chaves `ML-KEM` com tamanho válido mas coeficientes $\ge q = 3329$ (`TestPQHybridMLKEMInvalidEncapsulationKey`, FIPS 203 §7.2).
- **Teste ponta a ponta (Docker):** Conexão `sshclient` ↔ `sshserver` com `KEX_ALGO=mlkem768hqc3-sha384` validada com `SSH_DEBUG=1` (`KEX negociado: mlkem768hqc3-sha384`, `session ID (H)` de 48 bytes / SHA-384).

### 4.2. Benchmark Comparativo de KEX (`BenchmarkKexes`, 10 amostras via `benchstat`)

Ambiente: GitHub Codespace (`linux/amd64`, AMD EPYC 9V74, 2 vCPUs, Go 1.26.0, `liboqs v0.16.0` Release, `-benchtime=500ms -count=10`).

| Algoritmo KEX | Mediana (`sec/op`) | vs. `mlkem768x25519` | Payload (C + S) | Memória Go (`B/op`) | Alocações |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `curve25519-sha256` *(clássico)* | 0,59 ms ± 5% | 0,69× | 64 B | 11,86 KiB | 182 |
| `mlkem768x25519-sha256` *(baseline, Go stdlib)* | 0,86 ms ± 7% | **1,0×** | 2.336 B | 38,52 KiB | 194 |
| `mlkem512hqc1-sha256` *(Nível 1, `liboqs`)* | **8,74 ms ± 11%** | 10,1× | 8.242 B | 57,01 KiB | 181 |
| `mlkem768hqc3-sha384` *(Nível 3, `liboqs`)* | **25,99 ms ± 9%** | 30,1× | 15.764 B | 98,22 KiB | 181 |
| `mlkem1024hqc5-sha512` *(Nível 5, `liboqs`)* | **64,82 ms ± 5%** | 75,2× | 24.794 B | 127,6 KiB | 180 |

*(Apenas como referência histórica de ordem de grandeza em SSH clássico, sem equivalência de segurança NIST: no mesmo ambiente, `diffie-hellman-group14-sha256` (~112 bits clássicos) registrou 16,49 ms ± 4% e `diffie-hellman-group16-sha512` registrou 115,3 ms ± 19%.)*

### 4.3. Microbenchmark de Primitivos Isolados (`BenchmarkLiboqsPrimitives`, 10 amostras via `benchstat`)

| Primitivo (Implementação) | `KeyGen` | `Encap` (Servidor) | `Decap` (Cliente) | Ciclo Total |
| :--- | :---: | :---: | :---: | :---: |
| `ML-KEM-512` (`liboqs-go`) | 11,49 µs ± 6% | 12,06 µs ± 4% | 12,22 µs ± 4% | 35,77 µs |
| `ML-KEM-768` (`liboqs-go`) | 17,23 µs ± 5% | 17,53 µs ± 5% | 19,35 µs ± 4% | **54,11 µs** |
| `ML-KEM-1024` (`liboqs-go`) | 23,34 µs ± 4% | 24,13 µs ± 8% | 27,13 µs ± 2% | 74,60 µs |
| `ML-KEM-768` (`crypto/mlkem` Go stdlib) | 78,39 µs ± 9% | 56,93 µs ± 5% | 83,58 µs ± 4% | **218,90 µs** |
| `ML-KEM-1024` (`crypto/mlkem` Go stdlib) | 118,6 µs ± 2% | 87,33 µs ± 8% | 128,3 µs ± 11% | 334,23 µs |
| `HQC-1` (`liboqs-go`, C portável) | 1,45 ms ± 6% | 2,79 ms ± 3% | 4,16 ms ± 5% | **8,40 ms** |
| `HQC-3` (`liboqs-go`, C portável) | 4,37 ms ± 6% | 8,52 ms ± 3% | 12,82 ms ± 7% | **25,71 ms** |
| `HQC-5` (`liboqs-go`, C portável) | 10,38 ms ± 5% | 20,86 ms ± 5% | 31,29 ms ± 5% | **62,53 ms** |

> **Notas metodológicas:** (1) `B/op` contabiliza apenas alocações na heap do Go (não mede a heap C interna da `liboqs`); (2) o baseline `mlkem768x25519-sha256` usa `crypto/mlkem` (Go puro), enquanto os híbridos `ML-KEM || HQC` usam `liboqs-go` via CGo; (3) `BenchmarkKexes` roda sobre `memPipe()` em memória (latência de rede zero) em ambiente virtualizado (2 vCPUs).

### 4.4. Conclusões e Limitações

1. **Isolamento do custo de CPU:** Os microbenchmarks provam que o overhead de CGo não explica o fator ~30× no Nível 3 — `ML-KEM-768` via `liboqs-go` (`54,1 µs`) foi ~4× mais rápido que `crypto/mlkem` da stdlib Go (`218,9 µs`). **96% a 99% da latência** dos híbridos vem do **HQC** em implementação C portável (sem AVX2), com **~50% concentrados no `Decap`** (o cliente absorve ~67% da CPU total do KEX).
2. **Ordem de grandeza vs. SSH clássico:** O Nível 1 (`8,74 ms`) fica abaixo do `group14` (`16,49 ms`), enquanto o Nível 3 (`25,99 ms`) é ~1,6× mais lento que o `group14` e o Nível 5 (`64,82 ms`) fica abaixo do `group16` (`115,3 ms`). Como o KEX ocorre apenas na abertura da sessão, o custo de CPU nos Níveis 1 e 3 permanece viável para SSH interativo.
3. **Custo de rede (trabalho futuro):** No Nível 5, o servidor envia `15.989 B` (~15,6 KiB) no `kexECDHReplyMsg` — acima da janela inicial típica do TCP (IW10 ≈ 14,6 KiB), podendo exigir **1 RTT extra** em redes reais. Medições em rede emulada com latência e perda (ex.: `tc netem`) e fora de VM compartilhada ficam como próximo passo experimental.
4. **Subsídio para a Issue #5 (*batch* de KEX):** Como cada execução de Nível 3 custa ~26 ms e ~15,4 KiB na rede, empilhar $N$ execuções no handshake inicial escala linearmente em CPU e tráfego, além de exigir análise do impacto em *forward secrecy* caso segredos pré-gerados permaneçam em memória.