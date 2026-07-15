# Testes Disponiveis

Este arquivo documenta os testes automatizados do projeto IDEA-128.

## Comandos gerais

Listar todos os testes:

```bash
cargo test -- --list
```

Executar a suite normal:

```bash
cargo test
```

Executar em modo otimizado:

```bash
cargo test --release
```

Executar um teste especifico:

```bash
cargo test --release nome_do_teste
```

Mostrar a saida impressa por um teste:

```bash
cargo test --release nome_do_teste -- --nocapture
```

## Testes principais do IDEA-128

Arquivo: `src/idea_128.rs`

| Teste | Objetivo |
| --- | --- |
| `encrypts_and_decrypts_128_bit_blocks_for_all_key_sizes` | Verifica cifragem e decifragem de bloco de 128 bits com chaves de 128, 256, 384 e 512 bits. |
| `block_cipher_matches_algorithm_summary_sections_12_and_13` | Confirma que a implementacao segue os ciclos de cifragem e decifragem descritos nas secoes 12 e 13 de `ALGORITMO_IDEA_128.md`. |
| `internal_idea_matches_original_proposal_sample_vector` | Garante compatibilidade da primitiva IDEA interna com o vetor de exemplo do IDEA original quando usa o escalonamento nativo do IDEA. |
| `encrypts_and_decrypts_multiple_blocks` | Testa cifragem e decifragem de multiplos blocos. |
| `same_key_derives_the_same_ciphertext` | Garante determinismo para mesma chave e mesmo nonce padrao. |
| `different_keys_change_the_ciphertext` | Confirma que chaves diferentes produzem cifras diferentes. |
| `rejects_key_lengths_that_do_not_match_the_declared_size` | Valida rejeicao de tamanho de chave incorreto. |
| `derives_twelve_independent_idea_instances_and_a_sum_key` | Verifica derivacao das 12 instancias IDEA, XOR inicial, SUM final e contador CTR. |
| `key_sizes_use_distinct_hkdf_sha512_domains` | Confirma separacao de dominio HKDF-SHA-512 por tamanho de chave. |
| `different_message_nonces_change_the_derived_material` | Confirma que nonces diferentes alteram material derivado e cifra. |
| `parallel_bytes_match_sequential_blocks` | Compara cifragem paralela ECB com cifragem sequencial por blocos. |
| `ctr_encrypts_and_decrypts_arbitrary_length_bytes` | Testa CTR com mensagens de tamanho arbitrario, inclusive sem multiplo de bloco. |
| `ctr_parallel_matches_single_thread` | Garante que CTR paralelo gera o mesmo resultado que CTR com uma thread. |
| `ctr_counter_carries_from_low_half_into_high_half` | Verifica carry do contador CTR da metade baixa para a metade alta. |
| `ctr_counter_wraps_from_u128_max_back_to_zero` | Verifica wrap do contador CTR modulo `2^128`. |
| `file_padding_uses_random_bytes_instead_of_zero_bytes` | Confirma que padding de arquivo usa bytes aleatorios. |
| `file_modes_encrypt_and_decrypt_non_block_multiple_file` | Testa ECB, CBC e CTR em arquivo cujo tamanho nao e multiplo de 16 bytes, incluindo cabecalho e remocao de padding. |

## Benchmarks de 100 MiB

Os benchmarks abaixo estao marcados com `#[ignore]`, porque criam e processam arquivos de 100 MiB em `/tmp`.

Executar individualmente:

```bash
cargo test --release idea128_ecb_encrypts_and_decrypts_100mb_random_file_parallel -- --ignored --nocapture
cargo test --release idea128_ctr_encrypts_and_decrypts_100mb_random_file_parallel -- --ignored --nocapture
cargo test --release idea128_cbc_encrypts_and_decrypts_100mb_random_file -- --ignored --nocapture
cargo test --release aes256_gcm_encrypts_and_decrypts_100mb_random_file -- --ignored --nocapture
```

Os benchmarks aceitam parametros por variaveis de ambiente. Sem elas, usam 100 MiB e 8 threads:

```bash
IDEA128_ECB_BENCH_THREADS=16 \
IDEA128_ECB_BENCH_FILE_SIZE_BYTES=268435456 \
cargo test --release idea128_ecb_encrypts_and_decrypts_100mb_random_file_parallel -- --ignored --nocapture

IDEA128_CTR_BENCH_THREADS=16 \
IDEA128_CTR_BENCH_FILE_SIZE_BYTES=268435456 \
cargo test --release idea128_ctr_encrypts_and_decrypts_100mb_random_file_parallel -- --ignored --nocapture

IDEA128_CBC_BENCH_THREADS=16 \
IDEA128_CBC_BENCH_FILE_SIZE_BYTES=268435456 \
cargo test --release idea128_cbc_encrypts_and_decrypts_100mb_random_file -- --ignored --nocapture

AES256_GCM_BENCH_THREADS=16 \
AES256_GCM_BENCH_FILE_SIZE_BYTES=268435456 \
cargo test --release aes256_gcm_encrypts_and_decrypts_100mb_random_file -- --ignored --nocapture
```

- `IDEA128_ECB_BENCH_THREADS`: inteiro positivo com a quantidade maxima de threads. Padrao: `8`.
- `IDEA128_ECB_BENCH_FILE_SIZE_BYTES`: inteiro positivo com o tamanho do arquivo em bytes. Padrao: `104857600` (100 MiB). Deve ser multiplo de `16`, porque ECB opera em blocos de 128 bits.
- `IDEA128_CTR_BENCH_THREADS`: inteiro positivo com a quantidade maxima de threads. Padrao: `8`.
- `IDEA128_CTR_BENCH_FILE_SIZE_BYTES`: inteiro positivo com o tamanho do arquivo em bytes. Padrao: `104857600` (100 MiB). CTR aceita qualquer tamanho positivo.
- `IDEA128_CBC_BENCH_THREADS`: inteiro positivo com a quantidade solicitada de threads. Padrao: `8`. O encadeamento CBC continua sequencial entre blocos.
- `IDEA128_CBC_BENCH_FILE_SIZE_BYTES`: inteiro positivo com o tamanho do arquivo em bytes. Padrao: `104857600` (100 MiB). Deve ser multiplo de `16`, porque CBC opera em blocos de 128 bits.
- `AES256_GCM_BENCH_THREADS`: inteiro positivo com a quantidade solicitada de threads para manter paridade nos relatorios. Padrao: `8`. A chamada AES-256-GCM usada no teste e uma operacao unica.
- `AES256_GCM_BENCH_FILE_SIZE_BYTES`: inteiro positivo com o tamanho do arquivo em bytes. Padrao: `104857600` (100 MiB). AES-256-GCM aceita qualquer tamanho positivo.

| Teste | Objetivo |
| --- | --- |
| `idea128_ecb_encrypts_and_decrypts_100mb_random_file_parallel` | Mede cifragem e decifragem IDEA-128 em ECB com paralelismo. Aceita `IDEA128_ECB_BENCH_THREADS` e `IDEA128_ECB_BENCH_FILE_SIZE_BYTES`. |
| `idea128_ctr_encrypts_and_decrypts_100mb_random_file_parallel` | Mede cifragem e decifragem IDEA-128 em CTR com paralelismo. Aceita `IDEA128_CTR_BENCH_THREADS` e `IDEA128_CTR_BENCH_FILE_SIZE_BYTES`. |
| `idea128_cbc_encrypts_and_decrypts_100mb_random_file` | Mede cifragem e decifragem IDEA-128 em CBC. Aceita `IDEA128_CBC_BENCH_THREADS` e `IDEA128_CBC_BENCH_FILE_SIZE_BYTES`; o encadeamento CBC entre blocos continua sequencial. |
| `aes256_gcm_encrypts_and_decrypts_100mb_random_file` | Mede AES-256-GCM para comparacao de desempenho. Aceita `AES256_GCM_BENCH_THREADS` e `AES256_GCM_BENCH_FILE_SIZE_BYTES`; a chamada AES-GCM usada no teste e uma operacao unica. |

## Testes de criptoanalise

Arquivo: `src/cryptanalysis.rs`

### Difusao da fase 1

Estes testes avaliam somente a fase 1 do IDEA-128:

```text
(A, B) = IDEA[0].enc(A, B)
(C, D) = IDEA[1].enc(C, D)
(A, C) = IDEA[2].enc(A, C)
(B, D) = IDEA[3].enc(B, D)
(A, D) = IDEA[4].enc(A, D)
(B, C) = IDEA[5].enc(B, C)
```

Nao aplicam XOR inicial, fase 2 nem SUM final.

Executar com saida completa:

```bash
cargo test --release cryptanalysis::phase1_neutral_subkeys_single_bit_diffusion_walk -- --nocapture
cargo test --release cryptanalysis::phase1_first_additive_subkey_one_single_bit_diffusion_walk -- --nocapture
cargo test --release cryptanalysis::phase1_idea128_random_128_bit_key_schedule_diffusion_walk -- --nocapture
cargo test --release cryptanalysis::phase1_idea128_random_plaintext_single_bit_flip_avalanche_walk -- --nocapture
cargo test --release cryptanalysis::phase1_idea128_random_plaintexts_parametric_single_bit_flip_avalanche_report -- --nocapture
cargo test --release cryptanalysis::phase2_idea128_random_plaintexts_parametric_single_bit_flip_avalanche_report -- --nocapture
```

O teste `phase1_idea128_random_plaintext_single_bit_flip_avalanche_walk` aceita o parametro opcional `IDEA128_PHASE1_IDEA_ROUNDS`:

```bash
IDEA128_PHASE1_IDEA_ROUNDS=0 cargo test --release cryptanalysis::phase1_idea128_random_plaintext_single_bit_flip_avalanche_walk -- --nocapture
IDEA128_PHASE1_IDEA_ROUNDS=1 cargo test --release cryptanalysis::phase1_idea128_random_plaintext_single_bit_flip_avalanche_walk -- --nocapture
IDEA128_PHASE1_IDEA_ROUNDS=8 cargo test --release cryptanalysis::phase1_idea128_random_plaintext_single_bit_flip_avalanche_walk -- --nocapture
```

O valor `0`, tambem usado quando a variavel nao e informada, executa cada uma das 6 instancias IDEA da fase 1 de forma completa: 8 rodadas mais a transformacao final, isto e, 8,5 rodadas. Valores de `1` a `8` executam somente essa quantidade de rodadas completas por instancia, sem a transformacao final.

O teste `phase1_idea128_random_plaintexts_parametric_single_bit_flip_avalanche_report` usa a mesma regra de rodadas, mas tambem aceita parametros para quantidade de plaintexts e threads:

```bash
IDEA128_PHASE1_IDEA_ROUNDS=1 IDEA128_PHASE1_AVALANCHE_PLAINTEXTS=1000000 IDEA128_PHASE1_AVALANCHE_THREADS=8 cargo test --release cryptanalysis::phase1_idea128_random_plaintexts_parametric_single_bit_flip_avalanche_report -- --nocapture
```

Quando estas variaveis nao sao informadas, o teste usa `IDEA128_PHASE1_IDEA_ROUNDS=0`, `IDEA128_PHASE1_AVALANCHE_PLAINTEXTS=1000` e `IDEA128_PHASE1_AVALANCHE_THREADS=8`.

O teste `phase2_idea128_random_plaintexts_parametric_single_bit_flip_avalanche_report` aceita parametros equivalentes para a fase 2:

```bash
IDEA128_PHASE2_IDEA_ROUNDS=1 IDEA128_PHASE2_AVALANCHE_PLAINTEXTS=1000000 IDEA128_PHASE2_AVALANCHE_THREADS=8 cargo test --release cryptanalysis::phase2_idea128_random_plaintexts_parametric_single_bit_flip_avalanche_report -- --nocapture
```

Quando estas variaveis nao sao informadas, o teste usa `IDEA128_PHASE2_IDEA_ROUNDS=0`, `IDEA128_PHASE2_AVALANCHE_PLAINTEXTS=1000` e `IDEA128_PHASE2_AVALANCHE_THREADS=8`.

Teste estatistico pesado, ignorado por padrao:

```bash
cargo test --release cryptanalysis::phase1_idea128_1m_random_plaintexts_single_bit_flip_avalanche_summary -- --ignored --nocapture
cargo test --release cryptanalysis::phase1_phase2_idea128_1m_random_plaintexts_single_bit_flip_avalanche_summary -- --ignored --nocapture
cargo test --release cryptanalysis::phase2_idea128_1m_random_plaintexts_single_bit_flip_avalanche_summary -- --ignored --nocapture
cargo test --release cryptanalysis::idea128_1m_sequential_prefix_keys_full_schedule_diffusion_report -- --ignored --nocapture
cargo test --release cryptanalysis::phase1_idea128_random_key_nonce_1m_plaintexts_position_bias_summary -- --ignored --nocapture
cargo test --release cryptanalysis::phase1_idea128_random_key_nonce_1m_plaintexts_all_single_bit_deltas_differential_summary -- --ignored --nocapture
```

O teste `idea128_1m_sequential_prefix_keys_full_schedule_diffusion_report` tambem aceita o modo todos-contra-todos. Neste modo, todas as derivacoes geradas sao comparadas entre si, entao use uma quantidade menor de chaves:

```bash
IDEA128_KEY_SCHEDULE_PREFIX_KEYS=1000 IDEA128_KEY_SCHEDULE_PREFIX_THREADS=8 IDEA128_KEY_SCHEDULE_PREFIX_ALL_PAIRS=1 cargo test --release cryptanalysis::idea128_1m_sequential_prefix_keys_full_schedule_diffusion_report -- --ignored --nocapture
```

Sem `IDEA128_KEY_SCHEDULE_PREFIX_ALL_PAIRS=1`, os parametros antigos continuam iguais e o teste compara cada derivacao somente com a primeira:

```bash
IDEA128_KEY_SCHEDULE_PREFIX_KEYS=16 IDEA128_KEY_SCHEDULE_PREFIX_THREADS=2 cargo test --release cryptanalysis::idea128_1m_sequential_prefix_keys_full_schedule_diffusion_report -- --ignored --nocapture
```

| Teste | Objetivo |
| --- | --- |
| `phase1_neutral_subkeys_single_bit_diffusion_walk` | Usa subchaves neutras: multiplicativas iguais a `1` e aditivas/XOR iguais a `0`. Mostra o efeito de uma chave fraca/neutra sobre a difusao. |
| `phase1_first_additive_subkey_one_single_bit_diffusion_walk` | Usa subchaves neutras, mas altera a primeira subchave aditiva testada para `1`, permitindo observar aumento parcial de difusao. |
| `phase1_idea128_random_128_bit_key_schedule_diffusion_walk` | Gera chave aleatoria de 128 bits e nonce aleatorio de 256 bits, deriva subchaves pelo escalonamento IDEA-128 e mede a difusao da fase 1 com subchaves reais. |
| `phase1_idea128_random_plaintext_single_bit_flip_avalanche_walk` | Gera um bloco aleatorio de 128 bits, gera chave aleatoria de 128 bits e nonce aleatorio de 256 bits, deriva subchaves pelo escalonamento IDEA-128, cifra somente pela fase 1, mede a diferenca do resultado ao inverter cada bit do texto claro e grava relatorio HTML em `target/cryptanalysis/phase1_idea128_single_plaintext_avalanche_walk.html`. Permite controlar as rodadas de cada instancia IDEA da fase 1 com `IDEA128_PHASE1_IDEA_ROUNDS=0..8`. |
| `phase1_idea128_random_plaintexts_parametric_single_bit_flip_avalanche_report` | Gera varios plaintexts aleatorios, cifra cada um somente pela fase 1 e mede o efeito de inverter cada uma das 128 posicoes. Aceita `IDEA128_PHASE1_IDEA_ROUNDS=0..8`, `IDEA128_PHASE1_AVALANCHE_PLAINTEXTS` e `IDEA128_PHASE1_AVALANCHE_THREADS`. Grava relatorio HTML compacto em `target/cryptanalysis/phase1_idea128_parametric_plaintexts_avalanche.html`, agrupando os resultados por bit de entrada, bit de saida e histograma. |
| `phase2_idea128_random_plaintexts_parametric_single_bit_flip_avalanche_report` | Gera varios plaintexts aleatorios, aplica somente a fase 2 diretamente ao bloco de entrada e mede o efeito de inverter cada uma das 128 posicoes. Aceita `IDEA128_PHASE2_IDEA_ROUNDS=0..8`, `IDEA128_PHASE2_AVALANCHE_PLAINTEXTS` e `IDEA128_PHASE2_AVALANCHE_THREADS`. Grava relatorio HTML compacto em `target/cryptanalysis/phase2_idea128_parametric_plaintexts_avalanche.html`. |
| `phase1_idea128_1m_random_plaintexts_single_bit_flip_avalanche_summary` | Sorteia uma chave de 128 bits e um nonce de 256 bits a cada execucao, mede o efeito avalanche da fase 1 ao inverter cada um dos 128 bits de cada plaintext e grava relatorio HTML bilingue com sufixo numerico, como `target/cryptanalysis/phase1_idea128_1m_plaintexts_avalanche_summary_001.html`. Por padrao usa 1.000.000 plaintexts, 8 threads, 1 repeticao e vetor de controle `[8.5,8.5,8.5,8.5,8.5,8.5]`, mas aceita `IDEA128_PHASE1_AVALANCHE_PLAINTEXTS`, `IDEA128_PHASE1_AVALANCHE_THREADS`, `IDEA128_PHASE1_AVALANCHE_REPETITIONS` e `IDEA128_PHASE1_AVALANCHE_ROUND_CONTROL`. |
| `phase1_phase2_idea128_1m_random_plaintexts_single_bit_flip_avalanche_summary` | Sorteia uma chave de 128 bits e um nonce de 256 bits a cada execucao, gera 1.000.000 plaintexts aleatorios e mede a saida apos fase 1 + fase 2. Usa 8 threads e e ignorado por padrao por ser pesado. |
| `phase2_idea128_1m_random_plaintexts_single_bit_flip_avalanche_summary` | Sorteia uma chave de 128 bits e um nonce de 256 bits a cada execucao, mede somente a saida da fase 2 e grava relatorio HTML bilingue com sufixo numerico, como `target/cryptanalysis/phase2_idea128_1m_plaintexts_avalanche_summary_001.html`. Por padrao usa 1.000.000 plaintexts, 8 threads, 1 repeticao e vetor de controle `[8.5,8.5,8.5,8.5,8.5,8.5]`, mas aceita `IDEA128_PHASE2_AVALANCHE_PLAINTEXTS`, `IDEA128_PHASE2_AVALANCHE_THREADS`, `IDEA128_PHASE2_AVALANCHE_REPETITIONS` e `IDEA128_PHASE2_AVALANCHE_ROUND_CONTROL`. |
| `idea128_1m_sequential_prefix_keys_full_schedule_diffusion_report` | Gera 1.000.000 chaves sequenciais de 512 bits, monta os quatro tamanhos suportados pelo IDEA-128 a partir dos prefixos de 16, 32, 48 e 64 bytes, deriva os 1296 bytes completos do escalonamento com HKDF-SHA-512 e SHAKE-256 usando os dominios de PI e Euler por tamanho, e compara a primeira chave derivada contra todas as demais. Grava tabela HTML em `target/cryptanalysis/idea128_key_schedule_prefix_1m.html` com minimo, maximo, media e desvio padrao de bits diferentes por tamanho e no agregado. Aceita `IDEA128_KEY_SCHEDULE_PREFIX_KEYS`, `IDEA128_KEY_SCHEDULE_PREFIX_THREADS` e `IDEA128_KEY_SCHEDULE_PREFIX_ALL_PAIRS=1` para comparar todas as derivacoes entre si. |
| `phase1_idea128_random_key_nonce_1m_plaintexts_position_bias_summary` | Sorteia uma chave de 128 bits e um nonce de 256 bits a cada execucao, gera 1.000.000 plaintexts aleatorios e mede vies por posicao na fase 1, acumulando uma matriz `128 x 128` de frequencias `bit_entrada -> bit_saida`. Usa 8 threads e e ignorado por padrao por ser pesado. |
| `phase1_idea128_random_key_nonce_1m_plaintexts_all_single_bit_deltas_differential_summary` | Sorteia uma chave de 128 bits e um nonce de 256 bits a cada execucao, percorre os 128 valores de `Delta P` com um unico bit ligado, gera 1.000.000 pares `P, P XOR Delta P` aleatorios por posicao e mede a distribuicao de `Delta C = C XOR C*` na fase 1. Usa 8 threads, grava relatorio HTML em `target/cryptanalysis/phase1_idea128_differential_by_input_bit_1m.html` e e ignorado por padrao por ser pesado. |

Cada teste de difusao da fase 1 percorre 256 entradas:

- 128 blocos com todos os bits `0` e um unico bit `1` caminhando da posicao 1 ate a 128.
- 128 blocos com todos os bits `1` e um unico bit `0` caminhando da posicao 1 ate a 128.

A convencao de posicao e:

```text
1 = bit mais significativo do bloco de 128 bits
128 = bit menos significativo do bloco de 128 bits
```

Para cada caso, o teste imprime:

- quantidade de bits `1`;
- quantidade de bits `0`;
- posicoes dos bits `1`;
- posicoes dos bits `0`;
- resumo com minimo, maximo e media de bits `1`.

### Avalanche por fase

Os testes abaixo usam o escalonamento real do IDEA-128 para obter as subchaves e comparam o efeito avalanche por etapa. Eles nao aplicam XOR inicial nem SUM final.

```bash
cargo test --release cryptanalysis::phase1_idea128_random_plaintext_single_bit_flip_avalanche_walk -- --nocapture
cargo test --release cryptanalysis::phase1_idea128_random_plaintexts_parametric_single_bit_flip_avalanche_report -- --nocapture
cargo test --release cryptanalysis::phase2_idea128_random_plaintexts_parametric_single_bit_flip_avalanche_report -- --nocapture
cargo test --release cryptanalysis::phase1_idea128_1m_random_plaintexts_single_bit_flip_avalanche_summary -- --ignored --nocapture
cargo test --release cryptanalysis::phase1_phase2_idea128_1m_random_plaintexts_single_bit_flip_avalanche_summary -- --ignored --nocapture
cargo test --release cryptanalysis::phase2_idea128_1m_random_plaintexts_single_bit_flip_avalanche_summary -- --ignored --nocapture
cargo test --release cryptanalysis::idea128_1m_sequential_prefix_keys_full_schedule_diffusion_report -- --ignored --nocapture
cargo test --release cryptanalysis::phase1_idea128_random_key_nonce_1m_plaintexts_position_bias_summary -- --ignored --nocapture
cargo test --release cryptanalysis::phase1_idea128_random_key_nonce_1m_plaintexts_all_single_bit_deltas_differential_summary -- --ignored --nocapture
```

| Teste | Objetivo |
| --- | --- |
| `phase1_idea128_random_plaintext_single_bit_flip_avalanche_walk` | Gera um bloco aleatorio de 128 bits, gera chave aleatoria de 128 bits e nonce aleatorio de 256 bits, deriva as subchaves pelo escalonamento IDEA-128, cifra o bloco base somente pela fase 1 e depois inverte cada uma das 128 posicoes do texto claro para medir quantos bits mudam na saida da fase 1. O parametro `IDEA128_PHASE1_IDEA_ROUNDS=0..8` controla quantas rodadas cada uma das 6 instancias IDEA da fase 1 executa. Tambem grava relatorio HTML em `target/cryptanalysis/phase1_idea128_single_plaintext_avalanche_walk.html`. |
| `phase1_idea128_random_plaintexts_parametric_single_bit_flip_avalanche_report` | Versao parametrica do teste anterior para varios plaintexts aleatorios. Permite escolher rodadas por instancia, quantidade de plaintexts e threads por meio de variaveis de ambiente. Grava HTML compacto em `target/cryptanalysis/phase1_idea128_parametric_plaintexts_avalanche.html`, sem listar cada plaintext individualmente. |
| `phase2_idea128_random_plaintexts_parametric_single_bit_flip_avalanche_report` | Versao parametrica voltada para a fase 2 somente. Aplica a fase 2 diretamente ao bloco de entrada, sem XOR inicial, sem fase 1 e sem SUM final. Permite escolher rodadas por instancia IDEA, quantidade de plaintexts e threads por meio de variaveis de ambiente. Grava HTML compacto em `target/cryptanalysis/phase2_idea128_parametric_plaintexts_avalanche.html`. |
| `phase1_idea128_1m_random_plaintexts_single_bit_flip_avalanche_summary` | Usa chave aleatoria de 128 bits e nonce aleatorio de 256 bits por execucao, executa 128 inversoes por plaintext e permite configurar quantidade de plaintexts, threads, repeticoes sequenciais e o vetor de rodadas das 6 instancias IDEA da fase 1. Cada execucao grava um HTML bilingue separado com sufixo `_001`, `_002` etc. Se houver mais de uma repeticao, tambem grava `target/cryptanalysis/phase1_idea128_1m_plaintexts_avalanche_summary_average.html` com a media das execucoes. |
| `phase1_phase2_idea128_1m_random_plaintexts_single_bit_flip_avalanche_summary` | Sorteia uma chave de 128 bits e um nonce de 256 bits a cada execucao, gera 1.000.000 plaintexts aleatorios e mede a saida apos fase 1 + fase 2. Nao aplica XOR inicial nem SUM final. |
| `phase2_idea128_1m_random_plaintexts_single_bit_flip_avalanche_summary` | Usa chave aleatoria de 128 bits e nonce aleatorio de 256 bits por execucao, executa 128 inversoes por plaintext e permite configurar quantidade de plaintexts, threads, repeticoes sequenciais e o vetor de rodadas das 6 instancias IDEA da fase 2. Cada execucao grava um HTML bilingue separado com sufixo `_001`, `_002` etc. Se houver mais de uma repeticao, tambem grava `target/cryptanalysis/phase2_idea128_1m_plaintexts_avalanche_summary_average.html` com a media das execucoes. |
| `idea128_1m_sequential_prefix_keys_full_schedule_diffusion_report` | Testa a difusao dos 1296 bytes completos do escalonamento para chaves sequenciais prefixadas. Por padrao, a primeira derivacao, chave sequencial `0` como chave de 128 bits, e comparada com as demais 3.999.999 derivacoes. Com `IDEA128_KEY_SCHEDULE_PREFIX_ALL_PAIRS=1`, compara todas as derivacoes entre si e adiciona ao HTML uma tabela por combinacao de tamanhos. |
| `phase1_idea128_random_key_nonce_1m_plaintexts_position_bias_summary` | Mede vies por posicao na fase 1 com chave, nonce e plaintexts aleatorios a cada execucao. Para cada bit de entrada invertido, conta quantas vezes cada bit de saida muda em 1.000.000 plaintexts. |
| `phase1_idea128_random_key_nonce_1m_plaintexts_all_single_bit_deltas_differential_summary` | Mede criptoanalise diferencial experimental na fase 1 com chave, nonce e plaintexts aleatorios a cada execucao. Testa todos os 128 `Delta P` de um unico bit, resume o peso de Hamming de `Delta C`, calcula vies por bit de saida e grava uma matriz `input_position -> output_position` no arquivo de relatorio. |

A convencao de posicao deste teste e zero-based:

```text
0 = bit mais significativo do bloco de 128 bits
127 = bit menos significativo do bloco de 128 bits
```

Para cada posicao invertida, o teste imprime:

- posicao do bit invertido no texto claro;
- quantidade de bits alterados no criptograma;
- quantidade de bits inalterados no criptograma;
- posicoes dos bits alterados no criptograma;
- resumo com minimo, maximo e media de bits alterados.

O teste `phase1_idea128_random_plaintext_single_bit_flip_avalanche_walk` tambem grava o arquivo HTML `target/cryptanalysis/phase1_idea128_single_plaintext_avalanche_walk.html`, contendo explicacao do teste, metadados da execucao, sumario, tabela rolavel com as 128 inversoes e uma tabela de frequencia por posicao de saida.
No HTML, o campo "Rodadas IDEA por instancia" registra se a execucao usou IDEA completo (`0`) ou um numero parcial de rodadas (`1..=8`).
Na secao de frequencia por posicao de saida, o relatorio mostra primeiro um resumo com menor contagem, menor percentual, maior contagem, maior percentual e contagem media. Em seguida, a tabela detalhada informa quantas vezes cada bit de saida especifico mudou considerando as 128 inversoes de bits do plaintext.

O teste `phase1_idea128_random_plaintexts_parametric_single_bit_flip_avalanche_report` grava o arquivo HTML `target/cryptanalysis/phase1_idea128_parametric_plaintexts_avalanche.html`. Ele foi feito para execucoes maiores, como 1.000.000 plaintexts, sem gerar uma linha para cada plaintext. O relatorio contem:

- metadados da execucao, incluindo chave, nonce, rodadas, plaintexts e threads;
- sumario global com minimo, maximo, media, desvio padrao e faixas centrais;
- quadro por bit de entrada invertido, com 128 linhas agregadas;
- quadro por bit de saida, com menor e maior contagem/percentual;
- histograma global de bits alterados.

O teste `phase2_idea128_random_plaintexts_parametric_single_bit_flip_avalanche_report` grava o arquivo HTML `target/cryptanalysis/phase2_idea128_parametric_plaintexts_avalanche.html` com a mesma estrutura, mas avaliando somente a fase 2 aplicada diretamente ao bloco de entrada.

O teste com 1.000.000 plaintexts imprime:

- primeira entrada usada como amostra;
- chave e nonce da execucao;
- quantidade de threads;
- quantidade de plaintexts;
- vetor de controle das 6 instancias IDEA da fase 1;
- total de casos avaliados;
- minimo, maximo, media e desvio padrao de bits alterados;
- minimo, maximo e media por plaintext;
- percentual de casos nas faixas centrais `64 ± 16`, `64 ± 12`, `64 ± 8` e `64 ± 4`;
- histograma `bits_alterados=quantidade`.

O teste `phase1_idea128_1m_random_plaintexts_single_bit_flip_avalanche_summary` aceita estes parametros:

- `IDEA128_PHASE1_AVALANCHE_PLAINTEXTS`: inteiro positivo com a quantidade de plaintexts. Padrao: `1000000`.
- `IDEA128_PHASE1_AVALANCHE_THREADS`: inteiro positivo com a quantidade de threads. Padrao: `8`.
- `IDEA128_PHASE1_AVALANCHE_REPETITIONS`: inteiro positivo entre `1` e `999` com a quantidade de execucoes sequenciais. Padrao: `1`.
- `IDEA128_PHASE1_AVALANCHE_ROUND_CONTROL`: vetor com 6 numeros, com ou sem colchetes. Padrao: `[8.5,8.5,8.5,8.5,8.5,8.5]`.

Cada execucao sequencial usa uma nova chave, um novo nonce e novos plaintexts aleatorios. Os HTMLs individuais recebem sufixo numerico de tres digitos:

```text
target/cryptanalysis/phase1_idea128_1m_plaintexts_avalanche_summary_001.html
target/cryptanalysis/phase1_idea128_1m_plaintexts_avalanche_summary_002.html
...
target/cryptanalysis/phase1_idea128_1m_plaintexts_avalanche_summary_999.html
```

Quando `IDEA128_PHASE1_AVALANCHE_REPETITIONS` e maior que `1`, tambem e criado:

```text
target/cryptanalysis/phase1_idea128_1m_plaintexts_avalanche_summary_average.html
```

Esse relatorio agregado contem a media das medias, menor e maior media observadas, media dos desvios padrao, sumario combinado, tabela por execucao, faixas centrais combinadas e histograma combinado.

O vetor de controle segue a ordem das 6 instancias IDEA da fase 1:

| Indice | Par processado |
| --- | --- |
| `0` | `A,B` |
| `1` | `C,D` |
| `2` | `A,C` |
| `3` | `B,D` |
| `4` | `A,D` |
| `5` | `B,C` |

Cada valor do vetor aceita incrementos de `0.5` entre `0` e `8.5`:

- `0`: elimina a instancia; o par passa sem transformacao.
- `0.5`: aplica somente a transformacao final de chaves.
- `1` a `8`: executa essa quantidade de rodadas completas, sem transformacao final.
- `1.5` a `8.5`: executa as rodadas completas e tambem a transformacao final. `8.5` equivale ao IDEA completo.

Exemplos:

```bash
IDEA128_PHASE1_AVALANCHE_PLAINTEXTS=10000 IDEA128_PHASE1_AVALANCHE_THREADS=4 IDEA128_PHASE1_AVALANCHE_ROUND_CONTROL='[1,0,0,0,0,0]' cargo test --release cryptanalysis::phase1_idea128_1m_random_plaintexts_single_bit_flip_avalanche_summary -- --ignored --nocapture
IDEA128_PHASE1_AVALANCHE_PLAINTEXTS=1000000 IDEA128_PHASE1_AVALANCHE_THREADS=8 IDEA128_PHASE1_AVALANCHE_ROUND_CONTROL='[8.5,0,0,0,0,0.5]' cargo test --release cryptanalysis::phase1_idea128_1m_random_plaintexts_single_bit_flip_avalanche_summary -- --ignored --nocapture
IDEA128_PHASE1_AVALANCHE_PLAINTEXTS=10000 IDEA128_PHASE1_AVALANCHE_THREADS=4 IDEA128_PHASE1_AVALANCHE_REPETITIONS=10 IDEA128_PHASE1_AVALANCHE_ROUND_CONTROL='[1,1,1,1,0,0]' cargo test --release cryptanalysis::phase1_idea128_1m_random_plaintexts_single_bit_flip_avalanche_summary -- --ignored --nocapture
```

O teste `phase2_idea128_1m_random_plaintexts_single_bit_flip_avalanche_summary` usa a mesma estrutura profissional do teste da fase 1, mas aplica somente a fase 2 diretamente ao bloco de entrada. Ele aceita estes parametros:

- `IDEA128_PHASE2_AVALANCHE_PLAINTEXTS`: inteiro positivo com a quantidade de plaintexts. Padrao: `1000000`.
- `IDEA128_PHASE2_AVALANCHE_THREADS`: inteiro positivo com a quantidade de threads. Padrao: `8`.
- `IDEA128_PHASE2_AVALANCHE_REPETITIONS`: inteiro positivo entre `1` e `999` com a quantidade de execucoes sequenciais. Padrao: `1`.
- `IDEA128_PHASE2_AVALANCHE_ROUND_CONTROL`: vetor com 6 numeros, com ou sem colchetes. Padrao: `[8.5,8.5,8.5,8.5,8.5,8.5]`.

Cada execucao sequencial da fase 2 tambem usa uma nova chave, um novo nonce e novos plaintexts aleatorios. Os HTMLs individuais recebem sufixo numerico de tres digitos:

```text
target/cryptanalysis/phase2_idea128_1m_plaintexts_avalanche_summary_001.html
target/cryptanalysis/phase2_idea128_1m_plaintexts_avalanche_summary_002.html
...
target/cryptanalysis/phase2_idea128_1m_plaintexts_avalanche_summary_999.html
```

Quando `IDEA128_PHASE2_AVALANCHE_REPETITIONS` e maior que `1`, tambem e criado:

```text
target/cryptanalysis/phase2_idea128_1m_plaintexts_avalanche_summary_average.html
```

O vetor de controle segue a ordem local das 6 instancias IDEA da fase 2:

| Indice | Instancia processada |
| --- | --- |
| `0` | `ciclo 1: E = AB xor CD` |
| `1` | `ciclo 1: F = CD xor E` |
| `2` | `ciclo 2: E = AB xor CD` |
| `3` | `ciclo 2: F = CD xor E` |
| `4` | `ciclo 3: E = AB xor CD` |
| `5` | `ciclo 3: F = CD xor E` |

Cada valor do vetor aceita os mesmos incrementos de `0.5` entre `0` e `8.5`:

- `0`: elimina a instancia; o par passa sem transformacao IDEA.
- `0.5`: aplica somente a transformacao final de chaves.
- `1` a `8`: executa essa quantidade de rodadas completas, sem transformacao final.
- `1.5` a `8.5`: executa as rodadas completas e tambem a transformacao final. `8.5` equivale ao IDEA completo.

Exemplo:

```bash
IDEA128_PHASE2_AVALANCHE_PLAINTEXTS=10000 IDEA128_PHASE2_AVALANCHE_THREADS=4 IDEA128_PHASE2_AVALANCHE_REPETITIONS=10 IDEA128_PHASE2_AVALANCHE_ROUND_CONTROL='[1,1,1,1,0,0]' cargo test --release cryptanalysis::phase2_idea128_1m_random_plaintexts_single_bit_flip_avalanche_summary -- --ignored --nocapture
```

O teste de vies por posicao imprime:

- chave e nonce aleatorios sorteados para a execucao;
- quantidade de casos por bit de entrada;
- tamanho da matriz `128 x 128`;
- percentual medio de alteracao por par `bit_entrada -> bit_saida`;
- erro padrao esperado para uma distribuicao ideal de 50%;
- pares com menor, maior e maior vies absoluto;
- percentual de pares dentro de tolerancias de vies absoluto.

O teste diferencial com `Delta P` de um bit caminhante imprime:

- chave e nonce aleatorios sorteados para a execucao;
- primeira amostra `P`, `P XOR Delta P`, `C`, `C*` e `Delta C`;
- quantidade de posicoes de entrada testadas;
- quantidade de pares avaliados;
- caminho do arquivo de relatorio;
- distribuicao global do peso de Hamming de `Delta C`;
- vies minimo, maximo e maximo absoluto por bit de saida.

O arquivo de relatorio `target/cryptanalysis/phase1_idea128_differential_by_input_bit_1m.html` contem HTML UTF-8 com CSS e JavaScript locais. Ele inclui:

- resumo por cada uma das 128 posicoes de `Delta P`;
- matriz `input_position,output_position,count,percent,bias`;
- histograma de Hamming por posicao de entrada;
- sumario geral agregado.
