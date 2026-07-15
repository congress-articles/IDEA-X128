# Algoritmo IDEA-128

Este documento descreve o algoritmo implementado em `src/idea_128.rs`. O IDEA-128 é uma cifra experimental de bloco de 128 bits construída a partir de 12 execuções do IDEA original de 64 bits, com escalonamento de subchaves próprio baseado em HKDF-SHA-512 e SHAKE256.

O núcleo de bloco elimina as permutações binárias dependentes de bloco do IDEA composto anterior. Toda a transformação de bloco ocorre dentro de um núcleo de 128 bits, com um XOR inicial de 128 bits, doze execuções IDEA internas e uma soma final de 128 bits. A implementação também define um modo contador CTR para cifrar mensagens maiores que um bloco, usando um nonce aleatório de 256 bits por mensagem.

## 1. Parâmetros gerais

Bloco:

```text
128 bits = 16 bytes
```

Tamanhos de chave aceitos:

| Opção | Tamanho |
|---:|---:|
| 128 bits | 16 bytes |
| 256 bits | 32 bytes |
| 384 bits | 48 bytes |
| 512 bits | 64 bytes |

Componentes internos:

```text
12 instâncias IDEA de 64 bits
52 subchaves de 16 bits por instância IDEA
1 chave XOR inicial de 128 bits
1 chave SUM final de 128 bits
1 contador CTR de 128 bits derivado de chave e nonce
1 nonce externo de mensagem de 256 bits
```

Material total derivado por SHAKE256:

```text
12 * 52 * 2 bytes + 16 bytes + 16 bytes + 16 bytes = 1296 bytes
```

Onde:

```text
12 * 52 * 2 = 1248 bytes para subchaves IDEA
16 bytes para XOR inicial
16 bytes para SUM final
16 bytes para contador CTR
```

## 2. Representação do bloco

O bloco de entrada de 128 bits é interpretado em ordem big-endian e dividido em quatro palavras de 32 bits:

```text
P = A || B || C || D

A, B, C, D: palavras de 32 bits
```

Cada execução interna do IDEA recebe duas palavras de 32 bits, formando um bloco interno de 64 bits:

```text
IDEA(A, B) = IDEA64(A || B)
```

Para os ciclos intermediários, as palavras são agrupadas em dois blocos de 64 bits:

```text
AB = A || B
CD = C || D
```

Todas as conversões entre bytes, `u32`, `u64` e `u128` usam ordem big-endian.

## 3. Primitiva IDEA interna

Cada instância IDEA usa a estrutura original do IDEA:

```text
8 rodadas completas + transformação de saída
```

Cada instância recebe exatamente:

```text
52 subchaves de 16 bits
```

O algoritmo IDEA interno usa:

- multiplicação módulo `65537`, com a palavra zero representando `65536`;
- soma módulo `2^16`;
- XOR bit a bit;
- subchaves de decifragem derivadas a partir das subchaves de cifragem por inversos multiplicativos e aditivos.

A diferença em relação ao IDEA original está no escalonamento de chaves: o IDEA-128 não usa a rotação original de 25 bits. Todas as subchaves são derivadas por HKDF-SHA-512 seguido de SHAKE256.

## 4. Escalonamento de subchaves

O escalonamento de subchaves possui cinco partes: validação do tamanho da chave, incorporação do nonce de mensagem, derivação por HKDF-SHA-512, expansão por SHAKE256 e distribuição do material gerado.

### 4.1 Validação do tamanho da chave

A chave inicial deve ter exatamente o tamanho declarado:

```text
Bits128 -> 16 bytes
Bits256 -> 32 bytes
Bits384 -> 48 bytes
Bits512 -> 64 bytes
```

Se o tamanho real da chave não corresponder ao tamanho declarado, a criação do `Idea128` falha.

### 4.2 Nonce de mensagem

Cada mensagem deve receber um nonce aleatório de 256 bits:

```text
N_msg = 32 bytes aleatórios
```

Esse nonce não é secreto. Ele deve ser armazenado junto ao ciphertext para que a decifragem consiga reconstruir o mesmo material de chave.

Antes do HKDF, o nonce é concatenado com a chave inicial:

```text
IKM = chave_usuario || N_msg
```

Assim, a mesma chave de usuário produz subchaves, XOR inicial, SUM final e contador CTR diferentes para cada mensagem.

### 4.3 HKDF-SHA-512

O material `IKM` alimenta HKDF-SHA-512:

```text
HKDF-SHA-512(
    salt = salt_por_tamanho_de_chave,
    input_key_material = IKM
)
```

O `salt` não é uma string arbitrária. Para cada tamanho de chave, ele é derivado de uma janela diferente das primeiras 128 casas decimais de PI.

Cada janela possui 32 dígitos decimais. Esses 32 dígitos são interpretados como uma string hexadecimal de 32 caracteres, convertidos em 16 bytes, e então digeridos por SHA3-256:

```text
salt = SHA3-256(bytes_hex(janela_PI))
```

As janelas usadas para `salt` são:

| Tamanho da chave | Casas decimais de PI usadas como hexadecimal |
|---:|---|
| 128 bits | `14159265358979323846264338327950` |
| 256 bits | `28841971693993751058209749445923` |
| 384 bits | `07816406286208998628034825342117` |
| 512 bits | `06798214808651328230664709384460` |

O campo `info` também é diferente para cada tamanho de chave. Ele usa o mesmo procedimento, mas com as primeiras 128 casas decimais do número de Euler. Depois do hash SHA3-256, concatena-se `key_size_bits`:

```text
info = SHA3-256(bytes_hex(janela_Euler)) || key_size_bits
```

As janelas usadas para `info` são:

| Tamanho da chave | Casas decimais de Euler usadas como hexadecimal |
|---:|---|
| 128 bits | `71828182845904523536028747135266` |
| 256 bits | `24977572470936999595749669676277` |
| 384 bits | `24076630353547594571382178525166` |
| 512 bits | `42742746639193200305992181741359` |

O campo `key_size_bits` é codificado em big-endian como inteiro de 16 bits:

```text
128 -> 0x0080
256 -> 0x0100
384 -> 0x0180
512 -> 0x0200
```

O HKDF expande uma semente para o SHAKE256. O tamanho dessa semente depende do tamanho declarado da chave:

| Tamanho da chave | Saída do HKDF-SHA-512 |
|---:|---:|
| 128 bits | 64 bytes |
| 256 bits | 128 bytes |
| 384 bits | 256 bytes |
| 512 bits | 512 bytes |

Em forma compacta:

```text
shake_seed = HKDF-Expand(
    info = SHA3-256(bytes_hex(janela_Euler)) || key_size_bits,
    length = tamanho_por_chave
)
```

Isso faz com que a mesma sequência de bytes usada com tamanhos declarados diferentes produza domínios de derivação diferentes. O uso de PI para `salt` e Euler para `info` torna os valores determinísticos, públicos e derivados de constantes matemáticas conhecidas.

### 4.4 SHAKE256

Depois, SHAKE256 expande todo o material operacional. A entrada do SHAKE256 é a semente produzida pelo HKDF-SHA-512:

```text
SHAKE256(shake_seed)
```

Assim, o SHAKE256 recebe uma entrada de 64, 128, 256 ou 512 bytes, dependendo do tamanho declarado da chave.

A saída possui 1296 bytes:

```text
derived[0..1248]    -> subchaves das 12 instâncias IDEA
derived[1248..1264] -> chave XOR inicial de 128 bits
derived[1264..1280] -> chave SUM final de 128 bits
derived[1280..1296] -> contador CTR inicial de 128 bits
```

### 4.5 Distribuição das subchaves

Cada instância IDEA recebe 104 bytes:

```text
52 subchaves * 2 bytes = 104 bytes
```

A distribuição é sequencial:

```text
IDEA[0]  recebe derived[0..104]
IDEA[1]  recebe derived[104..208]
IDEA[2]  recebe derived[208..312]
...
IDEA[11] recebe derived[1144..1248]
```

Cada par de bytes é interpretado como uma subchave `u16` big-endian.

As chaves de XOR inicial e soma final são:

```text
K_xor = u128::from_be_bytes(derived[1248..1264])
K_sum = u128::from_be_bytes(derived[1264..1280])
```

O contador inicial do modo CTR é:

```text
CTR_high      = u64::from_be_bytes(derived[1280..1288])
CTR_low_start = u64::from_be_bytes(derived[1288..1296])
```

Como `derived` depende de `chave_usuario || N_msg`, o contador inicial também é específico da mensagem.

## 5. Cifragem de bloco

Entrada:

```text
P = A || B || C || D
```

### 5.1 XOR inicial

Antes da primeira fase, o bloco recebe um XOR de 128 bits:

```text
P0 = P XOR K_xor
```

O resultado `P0` é dividido em quatro palavras de 32 bits:

```text
P0 = A || B || C || D
```

### 5.2 Primeira fase: grafo completo entre A, B, C, D

A primeira fase aplica seis execuções IDEA sobre todos os pares das quatro palavras de 32 bits.

Camada 1:

```text
(A, B) = IDEA[0].enc(A, B)
(C, D) = IDEA[1].enc(C, D)
```

Camada 2:

```text
(A, C) = IDEA[2].enc(A, C)
(B, D) = IDEA[3].enc(B, D)
```

Camada 3:

```text
(A, D) = IDEA[4].enc(A, D)
(B, C) = IDEA[5].enc(B, C)
```

Após esta etapa:

```text
AB = A || B
CD = C || D
```

As chamadas dentro de cada camada são independentes entre si, mas as camadas são sequenciais.

### 5.3 Segunda fase: três ciclos sequenciais AB/CD

Depois da primeira fase, o algoritmo executa três ciclos. Cada ciclo usa duas instâncias IDEA:

```text
ciclo 0 usa IDEA[6]  e IDEA[7]
ciclo 1 usa IDEA[8]  e IDEA[9]
ciclo 2 usa IDEA[10] e IDEA[11]
```

Para cada ciclo:

```text
AB* = AB XOR CD
E   = IDEA[i].enc(AB*)

CD* = CD XOR E
F   = IDEA[i + 1].enc(CD*)

AB  = F
CD  = E
```

Em formula compacta:

```text
E = IDEA[i].enc(AB XOR CD)
F = IDEA[i + 1].enc(CD XOR E)

AB' = F
CD' = E
```

Esta fase possui seis execuções IDEA no total, mas dentro de cada ciclo as duas execuções são dependentes:

```text
F depende de E
```

Portanto, esses seis IDEAs não são diretamente paralelizáveis dentro do mesmo bloco.

### 5.4 Soma final de 128 bits

Após os três ciclos, o estado de 128 bits é:

```text
S = AB || CD
```

O ciphertext é produzido por uma soma módulo `2^128`:

```text
C = S + K_sum mod 2^128
```

No código, isso é feito por:

```text
u128::wrapping_add(K_sum)
```

## 6. Decifragem de bloco

A decifragem aplica as operações inversas em ordem inversa.

Entrada:

```text
C = bloco cifrado de 128 bits
```

### 6.1 Remover SUM final

Primeiro, remove-se a soma final:

```text
S = C - K_sum mod 2^128
```

No código, isso é feito por:

```text
u128::wrapping_sub(K_sum)
```

Depois:

```text
AB = bits altos de S
CD = bits baixos de S
```

### 6.2 Inverter os três ciclos AB/CD

Os ciclos são revertidos na ordem:

```text
ciclo 2
ciclo 1
ciclo 0
```

Na cifragem de um ciclo:

```text
E = IDEA[i].enc(AB_antigo XOR CD_antigo)
F = IDEA[i + 1].enc(CD_antigo XOR E)

AB_novo = F
CD_novo = E
```

Logo, na decifragem:

```text
E = CD_novo
F = AB_novo

CD_antigo = IDEA[i + 1].dec(F) XOR E
AB_antigo = IDEA[i].dec(E) XOR CD_antigo
```

Em passos:

```text
E  = CD
F  = AB
CD = IDEA[i + 1].dec(F) XOR E
AB = IDEA[i].dec(E) XOR CD
```

Ao final dos três ciclos inversos:

```text
AB = A || B
CD = C || D
```

### 6.3 Inverter a primeira fase

O estado volta a ser dividido em:

```text
A || B || C || D
```

As seis execuções da primeira fase são invertidas em ordem reversa:

Camada 3 inversa:

```text
(A, D) = IDEA[4].dec(A, D)
(B, C) = IDEA[5].dec(B, C)
```

Camada 2 inversa:

```text
(A, C) = IDEA[2].dec(A, C)
(B, D) = IDEA[3].dec(B, D)
```

Camada 1 inversa:

```text
(A, B) = IDEA[0].dec(A, B)
(C, D) = IDEA[1].dec(C, D)
```

Ao final das camadas inversas:

```text
P0 = A || B || C || D
```

### 6.4 Remover XOR inicial

O XOR inicial é removido aplicando a mesma chave:

```text
P = P0 XOR K_xor
```

O plaintext recuperado é:

```text
P
```

## 7. Contagem de operações por bloco

Por bloco de 128 bits, a cifragem executa:

```text
1 XOR inicial de 128 bits
6 execuções IDEA na primeira fase
6 execuções IDEA nos três ciclos AB/CD
1 soma final de 128 bits
```

Total:

```text
XOR128 + 12 execuções IDEA + SUM128
```

A decifragem executa a mesma quantidade:

```text
SUB128 + 12 execuções IDEA_DEC + XOR128
```

## 8. Paralelismo

Dentro de um bloco:

- as duas chamadas da camada 1 podem ser paralelas;
- as duas chamadas da camada 2 podem ser paralelas;
- as duas chamadas da camada 3 podem ser paralelas;
- os três ciclos AB/CD são sequenciais internamente, porque a segunda chamada de cada ciclo depende da primeira.

Entre blocos:

```text
blocos independentes podem ser cifrados ou decifrados em paralelo
```

A API paralela implementada divide o buffer em faixas de blocos de 128 bits e distribui essas faixas entre até 8 threads.

## 9. Observações de Uso

O `Idea128` implementado aqui é uma primitiva de bloco de 128 bits com um modo CTR experimental para cifrar mensagens maiores que um bloco. Ele não define, por si só, um modo autenticado de cifragem de arquivos.

Para uso em arquivos reais, ainda é necessário definir uma camada superior que trate:

- armazenamento e unicidade do nonce de 256 bits por mensagem;
- armazenamento do IV de 128 bits quando o modo for CBC;
- quantidade de bytes aleatórios adicionados no último bloco, quando o modo exigir padding;
- autenticação, por exemplo com MAC cobrindo cabeçalho e ciphertext.

O modo CTR não exige padding, porque o último bloco parcial usa apenas os bytes necessários do fluxo de chave. O nonce de mensagem nunca deve ser reutilizado com a mesma chave, pois isso reconstruiria o mesmo material operacional e poderia reutilizar fluxo de chave.

## 10. Modos de Operação

### 10.1 ECB

No modo ECB, cada bloco de 128 bits é cifrado diretamente pela primitiva `IDEA128.enc`.

Material por mensagem:

```text
N_msg: nonce aleatório de 256 bits usado antes do HKDF-SHA-512
```

Não há IV. Blocos iguais dentro da mesma mensagem ainda produzem blocos cifrados iguais, portanto ECB deve ser tratado apenas como modo de teste da primitiva, não como modo recomendado para arquivos reais.

### 10.2 CBC

No modo CBC, a mensagem usa dois valores públicos:

```text
N_msg: nonce aleatório de 256 bits usado antes do HKDF-SHA-512
IV:    vetor inicial aleatório de 128 bits
```

O nonce muda todo o material operacional da cifra para a mensagem. O IV evita repetição no primeiro bloco do encadeamento CBC.

Para cifragem:

```text
C_0 = IDEA128.enc(P_0 XOR IV)
C_j = IDEA128.enc(P_j XOR C_{j-1})
```

Para decifragem:

```text
P_0 = IDEA128.dec(C_0) XOR IV
P_j = IDEA128.dec(C_j) XOR C_{j-1}
```

O cabeçalho mínimo para CBC é:

```text
N_msg || IV || ciphertext
```

### 10.3 CTR

O modo contador transforma o IDEA-128 em uma cifra de fluxo por blocos. Ele não cifra diretamente o plaintext; em vez disso, cifra blocos de contador e aplica XOR entre o fluxo gerado e a mensagem.

Material público por mensagem:

```text
N_msg: nonce aleatório de 256 bits usado antes do HKDF-SHA-512
```

O contador de 128 bits não é armazenado separadamente: ele é derivado por SHAKE256 a partir de `chave_usuario || N_msg`.

### 10.4 Camada de Arquivo para Tamanhos Arbitrários

Para cifrar arquivos cujo tamanho não é múltiplo de 16 bytes, a camada de arquivo usa um campo de cabeçalho com a quantidade de bytes de preenchimento adicionados.

No modo ECB:

```text
Padded = plaintext || random_padding
padding_count = quantidade de bytes aleatórios adicionados, de 0 a 15
```

No modo CBC:

```text
Padded = plaintext || random_padding
padding_count = quantidade de bytes aleatórios adicionados, de 0 a 15
```

Na decifragem de ECB e CBC, o valor `padding_count` do cabeçalho indica quantos bytes finais devem ser ignorados após a decifragem. Os bytes de preenchimento devem ser aleatórios, gerados por fonte adequada para criptografia.

No modo CTR:

```text
padding_count = 0
```

CTR não adiciona bytes de preenchimento, porque o último bloco parcial usa apenas os bytes necessários do fluxo de chave.

O teste de arquivo usa um cabeçalho uniforme para todos os modos:

```text
magic || mode || padding_count || N_msg || IV || ciphertext
```

O cabeçalho fixo possui 58 bytes antes do ciphertext:

```text
8 bytes  magic
1 byte   mode
1 byte   padding_count
32 bytes N_msg
16 bytes IV
```

Os campos são:

| Campo | Tamanho | Descrição |
|---|---:|---|
| `magic` | 8 bytes | Identificador do formato de arquivo de teste. Na implementação atual, o valor é `I128FILE`. Ele permite rejeitar dados que não estão no formato esperado antes de tentar decifrar. |
| `mode` | 1 byte | Código do modo de operação usado no ciphertext: `1 = ECB`, `2 = CBC`, `3 = CTR`. |
| `padding_count` | 1 byte | Quantidade de bytes aleatórios adicionados ao final do plaintext antes da cifragem. Em ECB e CBC, o valor fica entre `0` e `15`. Em CTR, o valor é sempre `0`, porque CTR não adiciona padding. |
| `N_msg` | 32 bytes | Nonce público e aleatório da mensagem. Ele é concatenado à chave de usuário antes do HKDF-SHA-512, de modo que subchaves IDEA, `K_xor`, `K_sum` e contador CTR sejam diferentes para cada mensagem. |
| `IV` | 16 bytes | Vetor inicial público do CBC. No modo CBC, deve ser aleatório e único por mensagem. Nos modos ECB e CTR, fica reservado no cabeçalho para manter o formato uniforme; na implementação de teste atual, é preenchido com zero nesses modos. |
| `ciphertext` | variável | Conteúdo cifrado. Em ECB e CBC, o tamanho é sempre múltiplo de 16 bytes. Em CTR, o tamanho é igual ao tamanho original do plaintext. |

Na decifragem, a leitura ocorre nesta ordem:

1. verifica-se `magic`;
2. lê-se `mode` para selecionar ECB, CBC ou CTR;
3. lê-se `padding_count`;
4. lê-se `N_msg` e reconstrói-se o material de chave com HKDF-SHA-512 e SHAKE256;
5. lê-se `IV`, usado apenas em CBC;
6. decifra-se `ciphertext`;
7. em ECB e CBC, removem-se os últimos `padding_count` bytes do plaintext recuperado;
8. em CTR, `padding_count` deve ser `0` e nenhum byte é removido.

Esse cabeçalho é público. Ele não deve ser tratado como secreto. Em um formato de arquivo real, o cabeçalho também deve ser autenticado junto com o ciphertext para impedir alteração de modo, nonce, IV ou contador de padding.

## 11. Modo contador CTR

Esta seção detalha o funcionamento interno do modo CTR.

Cada bloco de contador tem 128 bits:

```text
T_j = CTR_high || CTR_low_j
```

Onde:

```text
CTR_high: 64 bits altos iniciais derivados de chave_usuario || N_msg
CTR_low_j: 64 bits baixos em big-endian
```

O ponto inicial completo é derivado de SHAKE256:

```text
CTR_0 = CTR_high || CTR_low_start
```

Os blocos seguintes incrementam o contador completo em aritmética módulo `2^128`:

```text
CTR_j = CTR_0 + j mod 2^128
```

Na representação em duas metades, isso significa:

```text
se CTR_low == 2^64 - 1 e for incrementado:
    CTR_low  = 0
    CTR_high = CTR_high + 1 mod 2^64

se CTR_high == 2^64 - 1 e também for incrementado:
    CTR_high = 0
```

Assim, o período do contador é de `2^128` blocos antes de repetir.

Para cada bloco:

```text
S_j = IDEA128.enc(T_j)
C_j = P_j XOR S_j
```

No último bloco parcial, usam-se apenas os primeiros bytes necessários de `S_j`.

A decifragem é idêntica:

```text
S_j = IDEA128.enc(T_j)
P_j = C_j XOR S_j
```

Como cada `T_j` é independente, os blocos CTR podem ser processados em paralelo. A implementação divide a mensagem em faixas de blocos e distribui essas faixas entre até 8 threads.

Regra crítica:

```text
Nunca reutilizar o mesmo par (chave_usuario, N_msg).
```

Se o mesmo fluxo CTR for reutilizado:

```text
C1 XOR C2 = P1 XOR P2
```

O que vaza uma relação direta entre os plaintexts.

## 12. Resumo da cifragem

```text
Entrada:
    P = A || B || C || D

XOR inicial:
    P0 = P XOR K_xor
    P0 = A || B || C || D

Fase 1:
    (A, B) = IDEA[0].enc(A, B)
    (C, D) = IDEA[1].enc(C, D)
    (A, C) = IDEA[2].enc(A, C)
    (B, D) = IDEA[3].enc(B, D)
    (A, D) = IDEA[4].enc(A, D)
    (B, C) = IDEA[5].enc(B, C)

Agrupamento:
    AB = A || B
    CD = C || D

Fase 2:
    repetir para (i = 6, 8, 10):
        E  = IDEA[i].enc(AB XOR CD)
        F  = IDEA[i + 1].enc(CD XOR E)
        AB = F
        CD = E

SUM:
    C = (AB || CD) + K_sum mod 2^128
```

## 13. Resumo da decifragem

```text
Entrada:
    C

Remover SUM:
    S = C - K_sum mod 2^128
    AB = high64(S)
    CD = low64(S)

Inverter fase 2:
    repetir para (i = 10, 8, 6):
        E       = CD
        F       = AB
        CD_old  = IDEA[i + 1].dec(F) XOR E
        AB_old  = IDEA[i].dec(E) XOR CD_old
        AB      = AB_old
        CD      = CD_old

Separar:
    A || B = AB
    C || D = CD

Inverter fase 1:
    (A, D) = IDEA[4].dec(A, D)
    (B, C) = IDEA[5].dec(B, C)
    (A, C) = IDEA[2].dec(A, C)
    (B, D) = IDEA[3].dec(B, D)
    (A, B) = IDEA[0].dec(A, B)
    (C, D) = IDEA[1].dec(C, D)

Remover XOR inicial:
    P0 = A || B || C || D
    P = P0 XOR K_xor

Saída:
    P
```

## 14. Testes de Avaliação

Os testes do `src/idea_128.rs` estão no módulo `idea_128::tests`.

### 14.1 Testes rápidos do IDEA-128

Executa todos os testes não ignorados do módulo `idea_128`:

```bash
cargo test --release idea_128::tests -- --nocapture
```

Esses testes verificam reversibilidade de blocos, derivação de material, rejeição de chaves inválidas, equivalência entre processamento sequencial e paralelo, arquivo com tamanho não múltiplo de 16 bytes, CTR com entrada parcial e comportamento do contador de 128 bits.

### 14.2 Compatibilidade da primitiva IDEA interna

O IDEA-128 usa escalonamento de chaves próprio baseado em HKDF-SHA-512 e SHAKE256, portanto não é compatível em nível de ciphertext com o IDEA original quando recebe uma chave de usuário normal.

Mesmo assim, o núcleo interno de 64 bits deve executar corretamente a primitiva IDEA original. Para validar isso, o teste `internal_idea_matches_original_proposal_sample_vector` recria o escalonamento nativo do IDEA descrito no apêndice do artigo original: a chave de 128 bits é dividida em oito subchaves de 16 bits e, depois, o registrador de chave é rotacionado 25 bits para a esquerda até produzir as 52 subchaves.

O vetor usado é o do apêndice:

```text
chave de usuário em subblocos de 16 bits:
    1 2 3 4 5 6 7 8

plaintext:
    0 1 2 3

ciphertext esperado:
    16379 12571 2628 1659

decifragem esperada com DK:
    0 1 2 3
```

O teste também compara as 52 subchaves de cifragem e as 52 subchaves de decifragem geradas pelo código com as tabelas do apêndice. Assim, ele verifica em conjunto:

- geração das subchaves nativas do IDEA por rotação de 25 bits;
- multiplicação módulo `65537` com zero representando `65536`;
- soma módulo `2^16`;
- oito rodadas IDEA;
- transformação de saída;
- geração das subchaves de decifragem por inversos multiplicativos e aditivos.

Comando:

```bash
cargo test --release internal_idea_matches_original_proposal_sample_vector -- --nocapture
```

### 14.3 Testes funcionais individuais

| Teste | Comando | Descrição |
|---|---|---|
| Compatibilidade com o vetor do IDEA original | `cargo test --release internal_idea_matches_original_proposal_sample_vector -- --nocapture` | Valida a primitiva IDEA interna contra o vetor do apêndice do artigo original usando o escalonamento nativo por rotação de 25 bits. |
| Resumos das seções 12 e 13 | `cargo test --release block_cipher_matches_algorithm_summary_sections_12_and_13 -- --nocapture` | Reimplementa explicitamente a cifragem e a decifragem descritas nos resumos das seções 12 e 13 e compara com os métodos otimizados `encrypt_block_bytes` e `decrypt_block_bytes`. |
| Blocos de 128 bits para todos os tamanhos de chave | `cargo test --release encrypts_and_decrypts_128_bit_blocks_for_all_key_sizes -- --nocapture` | Confirma cifragem e decifragem de um bloco para chaves de 128, 256, 384 e 512 bits. |
| Múltiplos blocos | `cargo test --release encrypts_and_decrypts_multiple_blocks -- --nocapture` | Verifica roundtrip de uma lista de blocos de 128 bits. |
| Mesma chave, mesmo ciphertext | `cargo test --release same_key_derives_the_same_ciphertext -- --nocapture` | Confirma determinismo da primitiva com a mesma chave e nonce padrão. |
| Chaves diferentes | `cargo test --release different_keys_change_the_ciphertext -- --nocapture` | Confirma que chaves diferentes produzem ciphertext diferente para o mesmo bloco. |
| Tamanho de chave inválido | `cargo test --release rejects_key_lengths_that_do_not_match_the_declared_size -- --nocapture` | Confirma que a construção rejeita chave cujo tamanho não bate com o tamanho declarado. |
| Material derivado | `cargo test --release derives_twelve_independent_idea_instances_and_a_sum_key -- --nocapture` | Verifica que as 12 instâncias IDEA recebem subchaves distintas e que XOR inicial, SUM e contador são derivados. |
| Domínios HKDF-SHA-512 | `cargo test --release key_sizes_use_distinct_hkdf_sha512_domains -- --nocapture` | Verifica que cada tamanho de chave usa tamanho de semente, `salt` e `info` distintos na derivação HKDF-SHA-512. |
| Nonces diferentes | `cargo test --release different_message_nonces_change_the_derived_material -- --nocapture` | Confirma que nonce de mensagem diferente altera XOR inicial, contador e ciphertext. |
| Paralelo igual ao sequencial | `cargo test --release parallel_bytes_match_sequential_blocks -- --nocapture` | Compara a API paralela de blocos independentes com o processamento sequencial. |
| CTR com tamanho arbitrário | `cargo test --release ctr_encrypts_and_decrypts_arbitrary_length_bytes -- --nocapture` | Verifica CTR em entrada que não é múltipla de 16 bytes. |
| Arquivo com tamanho não múltiplo de 16 | `cargo test --release file_modes_encrypt_and_decrypt_non_block_multiple_file -- --nocapture` | Verifica cifragem e decifragem de arquivo em ECB, CBC e CTR; ECB/CBC usam padding aleatório indicado no cabeçalho e CTR registra zero bytes de padding. |
| CTR paralelo igual a uma thread | `cargo test --release ctr_parallel_matches_single_thread -- --nocapture` | Confirma que o CTR paralelo produz a mesma saída que o CTR com uma thread. |
| Carry do contador CTR | `cargo test --release ctr_counter_carries_from_low_half_into_high_half -- --nocapture` | Verifica que `CTR_low = 2^64 - 1` incrementa `CTR_high` e volta `CTR_low` para zero. |
| Wrap do contador CTR | `cargo test --release ctr_counter_wraps_from_u128_max_back_to_zero -- --nocapture` | Verifica que o contador `2^128 - 1` volta para zero no próximo bloco. |

### 14.4 Benchmarks de 100 MiB

Estes testes são marcados como `ignored`, pois criam e processam arquivos temporários de 100 MiB.

| Teste | Comando | Descrição |
|---|---|---|
| ECB paralelo | `cargo test --release idea128_ecb_encrypts_and_decrypts_100mb_random_file_parallel -- --ignored --nocapture` | Mede cifragem e decifragem em ECB usando o cabeçalho uniforme de teste, nonce aleatório de 256 bits, `padding_count = 0` e IV reservado zerado. |
| CTR paralelo | `cargo test --release idea128_ctr_encrypts_and_decrypts_100mb_random_file_parallel -- --ignored --nocapture` | Mede cifragem e decifragem em CTR usando o cabeçalho uniforme de teste, nonce aleatório de 256 bits, contador de 128 bits derivado, `padding_count = 0` e IV reservado zerado. |
| CBC sequencial | `cargo test --release idea128_cbc_encrypts_and_decrypts_100mb_random_file -- --ignored --nocapture` | Mede cifragem e decifragem em CBC usando o cabeçalho uniforme de teste, nonce aleatório de 256 bits, IV aleatório de 128 bits e `padding_count = 0` para o arquivo de 100 MiB. |
| AES-256-GCM comparativo | `cargo test --release aes256_gcm_encrypts_and_decrypts_100mb_random_file -- --ignored --nocapture` | Mede cifragem autenticada AES-256-GCM sobre o mesmo arquivo sintético de 100 MiB, usando chave aleatória de 256 bits, nonce GCM de 96 bits e tag de autenticação de 128 bits. |

Para executar todos os benchmarks ignorados do módulo `idea_128` em uma única chamada:

```bash
cargo test --release idea_128::tests -- --ignored --nocapture
```
