use hkdf::Hkdf;
use rand::{
    RngCore, SeedableRng,
    rngs::{OsRng, StdRng},
};
use sha2::Sha512;
use sha3::{
    Digest as Sha3Digest, Sha3_256, Shake256,
    digest::{ExtendableOutput, Update as DigestUpdate, XofReader},
};
use std::{
    env,
    fs::{File, create_dir_all},
    io::{BufWriter, Write},
    thread,
};

const BLOCK_BITS: usize = 128;
const BLOCK_BYTES: usize = 16;
const WORD_BITS: usize = 32;
const IDEA_ROUNDS: usize = 8;
const PHASE1_IDEA_INSTANCES: usize = 6;
const IDEA_SUBKEYS: usize = 52;
const IDEA_SUBKEY_BYTES: usize = IDEA_SUBKEYS * 2;
const IDEA_INSTANCES: usize = 12;
const IDEA128_MESSAGE_NONCE_BYTES: usize = 32;
const INITIAL_XOR_KEY_BYTES: usize = 16;
const SUM_KEY_BYTES: usize = 16;
const CTR_COUNTER_BYTES: usize = 16;
const HKDF_DIGEST_BYTES: usize = 32;
const HKDF_INFO_BYTES: usize = HKDF_DIGEST_BYTES + 2;
const HEX_DIGIT_WINDOW_BYTES: usize = 16;
const DERIVED_BYTES: usize =
    IDEA_INSTANCES * IDEA_SUBKEY_BYTES + INITIAL_XOR_KEY_BYTES + SUM_KEY_BYTES + CTR_COUNTER_BYTES;
const MODULO: i32 = 65_537;
const AVALANCHE_EXPECTED_CHANGED_BITS: usize = BLOCK_BITS / 2;
const AVALANCHE_CENTRAL_RANGE_RADII: [usize; 4] = [16, 12, 8, 4];
const PI_128_HEX_DIGIT_WINDOW: &str = "14159265358979323846264338327950";
const EULER_128_HEX_DIGIT_WINDOW: &str = "71828182845904523536028747135266";
const PHASE1_SINGLE_PLAINTEXT_AVALANCHE_REPORT_PATH: &str =
    "target/cryptanalysis/phase1_idea128_single_plaintext_avalanche_walk.html";
const PHASE1_PARAMETRIC_AVALANCHE_REPORT_PATH: &str =
    "target/cryptanalysis/phase1_idea128_parametric_plaintexts_avalanche.html";
const PHASE2_PARAMETRIC_AVALANCHE_REPORT_PATH: &str =
    "target/cryptanalysis/phase2_idea128_parametric_plaintexts_avalanche.html";
const PHASE1_1M_AVALANCHE_SUMMARY_REPORT_PATH: &str =
    "target/cryptanalysis/phase1_idea128_1m_plaintexts_avalanche_summary.html";
const PHASE1_1M_AVALANCHE_AVERAGE_REPORT_PATH: &str =
    "target/cryptanalysis/phase1_idea128_1m_plaintexts_avalanche_summary_average.html";
const PHASE2_1M_AVALANCHE_SUMMARY_REPORT_PATH: &str =
    "target/cryptanalysis/phase2_idea128_1m_plaintexts_avalanche_summary.html";
const PHASE2_1M_AVALANCHE_AVERAGE_REPORT_PATH: &str =
    "target/cryptanalysis/phase2_idea128_1m_plaintexts_avalanche_summary_average.html";
const PHASE1_DIFFERENTIAL_POSITION_WALK_REPORT_PATH: &str =
    "target/cryptanalysis/phase1_idea128_differential_by_input_bit_1m.html";
const PHASE1_AVALANCHE_IDEA_ROUNDS_ENV: &str = "IDEA128_PHASE1_IDEA_ROUNDS";
const PHASE1_AVALANCHE_PLAINTEXTS_ENV: &str = "IDEA128_PHASE1_AVALANCHE_PLAINTEXTS";
const PHASE1_AVALANCHE_THREADS_ENV: &str = "IDEA128_PHASE1_AVALANCHE_THREADS";
const PHASE1_AVALANCHE_ROUND_CONTROL_ENV: &str = "IDEA128_PHASE1_AVALANCHE_ROUND_CONTROL";
const PHASE1_AVALANCHE_REPETITIONS_ENV: &str = "IDEA128_PHASE1_AVALANCHE_REPETITIONS";
const PHASE2_AVALANCHE_IDEA_ROUNDS_ENV: &str = "IDEA128_PHASE2_IDEA_ROUNDS";
const PHASE2_AVALANCHE_PLAINTEXTS_ENV: &str = "IDEA128_PHASE2_AVALANCHE_PLAINTEXTS";
const PHASE2_AVALANCHE_THREADS_ENV: &str = "IDEA128_PHASE2_AVALANCHE_THREADS";
const PHASE2_AVALANCHE_ROUND_CONTROL_ENV: &str = "IDEA128_PHASE2_AVALANCHE_ROUND_CONTROL";
const PHASE2_AVALANCHE_REPETITIONS_ENV: &str = "IDEA128_PHASE2_AVALANCHE_REPETITIONS";
const KEY_SCHEDULE_PREFIX_KEYS_ENV: &str = "IDEA128_KEY_SCHEDULE_PREFIX_KEYS";
const KEY_SCHEDULE_PREFIX_THREADS_ENV: &str = "IDEA128_KEY_SCHEDULE_PREFIX_THREADS";
const KEY_SCHEDULE_PREFIX_ALL_PAIRS_ENV: &str = "IDEA128_KEY_SCHEDULE_PREFIX_ALL_PAIRS";
const KEY_SCHEDULE_PREFIX_REPORT_PATH: &str =
    "target/cryptanalysis/idea128_key_schedule_prefix_1m.html";
const KEY_SCHEDULE_PREFIX_DEFAULT_KEYS: usize = 1_000_000;
const KEY_SCHEDULE_PREFIX_DEFAULT_THREADS: usize = 8;
const KEY_SCHEDULE_KEY_BYTES: usize = 64;
const DERIVED_BITS: usize = DERIVED_BYTES * 8;
const PI_HEX_DIGIT_WINDOWS: [&str; 4] = [
    "14159265358979323846264338327950",
    "28841971693993751058209749445923",
    "07816406286208998628034825342117",
    "06798214808651328230664709384460",
];
const EULER_HEX_DIGIT_WINDOWS: [&str; 4] = [
    "71828182845904523536028747135266",
    "24977572470936999595749669676277",
    "24076630353547594571382178525166",
    "42742746639193200305992181741359",
];

#[test]
fn phase1_neutral_subkeys_single_bit_diffusion_walk() {
    let subkeys = neutral_idea_subkeys();
    let records = collect_phase1_diffusion_records(&subkeys);

    print_phase1_diffusion_records(
        "IDEA-128 phase 1 neutral-subkey diffusion test",
        "neutral subkeys: MUL = 1, ADD = 0",
        &records,
    );
}

#[test]
fn phase1_first_additive_subkey_one_single_bit_diffusion_walk() {
    let mut subkeys = neutral_idea_subkeys();
    subkeys[2] = 1;

    let records = collect_phase1_diffusion_records(&subkeys);

    print_phase1_diffusion_records(
        "IDEA-128 phase 1 first-additive-subkey-is-one diffusion test",
        "Z3 = 1; remaining subkeys neutral: MUL = 1, ADD = 0",
        &records,
    );
}

#[test]
fn phase1_idea128_random_128_bit_key_schedule_diffusion_walk() {
    let mut user_key = [0; BLOCK_BYTES];
    OsRng.fill_bytes(&mut user_key);

    let mut message_nonce = [0; IDEA128_MESSAGE_NONCE_BYTES];
    OsRng.fill_bytes(&mut message_nonce);

    let instance_subkeys = derive_idea128_128_bit_instance_subkeys(&user_key, &message_nonce);
    let records = collect_phase1_diffusion_records_with_instance_subkeys(&instance_subkeys);

    println!("random user key : {}", format_hex(&user_key));
    println!("message nonce   : {}", format_hex(&message_nonce));

    print_phase1_diffusion_records(
        "IDEA-128 phase 1 random 128-bit key-schedule diffusion test",
        "subkeys derived by IDEA-128 HKDF-SHA-512 + SHAKE256; only IDEA[0..5] are used",
        &records,
    );
}

#[test]
fn phase1_idea128_random_plaintext_single_bit_flip_avalanche_walk() {
    let idea_rounds = phase1_avalanche_idea_rounds_from_env();
    let mut plaintext = [0; BLOCK_BYTES];
    OsRng.fill_bytes(&mut plaintext);

    let mut user_key = [0; BLOCK_BYTES];
    OsRng.fill_bytes(&mut user_key);

    let mut message_nonce = [0; IDEA128_MESSAGE_NONCE_BYTES];
    OsRng.fill_bytes(&mut message_nonce);

    let instance_subkeys = derive_idea128_128_bit_instance_subkeys(&user_key, &message_nonce);
    let baseline_ciphertext =
        encrypt_phase1_with_instance_subkeys_round_limit(plaintext, &instance_subkeys, idea_rounds);
    let mut records = Vec::with_capacity(BLOCK_BITS);

    for flipped_position in 0..BLOCK_BITS {
        let mutated_plaintext = flip_bit_zero_based(plaintext, flipped_position);
        let mutated_ciphertext = encrypt_phase1_with_instance_subkeys_round_limit(
            mutated_plaintext,
            &instance_subkeys,
            idea_rounds,
        );
        let difference = xor_blocks(baseline_ciphertext, mutated_ciphertext);
        let changed_positions = bit_positions_with_value_zero_based(difference, true);

        assert_ne!(mutated_plaintext, plaintext);
        assert_ne!(mutated_ciphertext, baseline_ciphertext);
        assert!(!changed_positions.is_empty());

        records.push(AvalancheRecord {
            flipped_position,
            changed_bits: changed_positions.len(),
            unchanged_bits: BLOCK_BITS - changed_positions.len(),
            changed_positions,
        });
    }

    println!("IDEA-128 phase 1 single-bit plaintext avalanche test");
    println!("position convention: 0 = most significant bit of the 128-bit block");
    println!("scope: phase 1 only; initial XOR, phase 2 and final SUM are not applied");
    println!("IDEA rounds     : {}", format_idea_round_limit(idea_rounds));
    println!("random plaintext: {}", format_hex(&plaintext));
    println!("random user key : {}", format_hex(&user_key));
    println!("message nonce   : {}", format_hex(&message_nonce));
    println!("baseline phase 1: {}", format_hex(&baseline_ciphertext));
    println!("tested flips    : {}", records.len());
    println!("report file     : {PHASE1_SINGLE_PLAINTEXT_AVALANCHE_REPORT_PATH}");

    let output_position_counts = avalanche_output_position_counts(&records);

    write_phase1_single_plaintext_avalanche_report(
        PHASE1_SINGLE_PLAINTEXT_AVALANCHE_REPORT_PATH,
        plaintext,
        baseline_ciphertext,
        &user_key,
        &message_nonce,
        idea_rounds,
        &records,
        &output_position_counts,
    );

    print_avalanche_summary(&records);
    print_avalanche_output_position_summary(&output_position_counts, records.len());

    for record in records {
        println!(
            "flipped_position={:03} changed_bits={:03} unchanged_bits={:03} changed_positions={}",
            record.flipped_position,
            record.changed_bits,
            record.unchanged_bits,
            format_positions(&record.changed_positions)
        );
    }
}

#[test]
fn phase1_idea128_random_plaintexts_parametric_single_bit_flip_avalanche_report() {
    const DEFAULT_PLAINTEXTS: usize = 1_000;
    const DEFAULT_THREADS: usize = 8;

    let idea_rounds = phase1_avalanche_idea_rounds_from_env();
    let plaintexts =
        positive_usize_from_env_or_default(PHASE1_AVALANCHE_PLAINTEXTS_ENV, DEFAULT_PLAINTEXTS);
    let threads = positive_usize_from_env_or_default(PHASE1_AVALANCHE_THREADS_ENV, DEFAULT_THREADS);

    let mut user_key = [0; BLOCK_BYTES];
    OsRng.fill_bytes(&mut user_key);

    let mut message_nonce = [0; IDEA128_MESSAGE_NONCE_BYTES];
    OsRng.fill_bytes(&mut message_nonce);

    let instance_subkeys = derive_idea128_128_bit_instance_subkeys(&user_key, &message_nonce);
    let result = collect_parametric_avalanche_summary(
        plaintexts,
        threads,
        idea_rounds,
        instance_subkeys,
        encrypt_phase1_with_instance_subkeys_round_limit,
    );
    let (first_plaintext, first_phase1) = result
        .first_sample
        .expect("at least one worker must process plaintexts");

    write_parametric_avalanche_report(
        PHASE1_PARAMETRIC_AVALANCHE_REPORT_PATH,
        "IDEA-128 - Avalanche Paramétrico da Fase 1",
        "fase 1",
        "Somente fase 1; XOR inicial, fase 2 e SUM final não são aplicados",
        "Saída da fase 1 do primeiro plaintext",
        plaintexts,
        threads,
        idea_rounds,
        &user_key,
        &message_nonce,
        first_plaintext,
        first_phase1,
        &result.summary,
        &result.input_summaries,
        &result.output_position_counts,
    );

    println!("IDEA-128 phase 1 parametrized plaintext avalanche report");
    println!("position convention: 0 = most significant bit of the 128-bit block");
    println!("scope: phase 1 only; initial XOR, phase 2 and final SUM are not applied");
    println!("IDEA rounds     : {}", format_idea_round_limit(idea_rounds));
    println!("random user key : {}", format_hex(&user_key));
    println!("message nonce   : {}", format_hex(&message_nonce));
    println!("first plaintext : {}", format_hex(&first_plaintext));
    println!("first phase 1   : {}", format_hex(&first_phase1));
    println!("threads         : {threads}");
    println!("plaintexts      : {plaintexts}");
    println!("flips/plaintext : {BLOCK_BITS}");
    println!("total flips     : {}", result.summary.cases);
    println!("report file     : {PHASE1_PARAMETRIC_AVALANCHE_REPORT_PATH}");
    result.summary.print();
    print_avalanche_output_position_summary(&result.output_position_counts, result.summary.cases);
}

#[test]
fn phase2_idea128_random_plaintexts_parametric_single_bit_flip_avalanche_report() {
    const DEFAULT_PLAINTEXTS: usize = 1_000;
    const DEFAULT_THREADS: usize = 8;

    let idea_rounds = idea_rounds_from_env(PHASE2_AVALANCHE_IDEA_ROUNDS_ENV);
    let plaintexts =
        positive_usize_from_env_or_default(PHASE2_AVALANCHE_PLAINTEXTS_ENV, DEFAULT_PLAINTEXTS);
    let threads = positive_usize_from_env_or_default(PHASE2_AVALANCHE_THREADS_ENV, DEFAULT_THREADS);

    let mut user_key = [0; BLOCK_BYTES];
    OsRng.fill_bytes(&mut user_key);

    let mut message_nonce = [0; IDEA128_MESSAGE_NONCE_BYTES];
    OsRng.fill_bytes(&mut message_nonce);

    let instance_subkeys = derive_idea128_128_bit_instance_subkeys(&user_key, &message_nonce);
    let result = collect_parametric_avalanche_summary(
        plaintexts,
        threads,
        idea_rounds,
        instance_subkeys,
        encrypt_phase2_with_instance_subkeys_round_limit,
    );
    let (first_plaintext, first_phase2) = result
        .first_sample
        .expect("at least one worker must process plaintexts");

    write_parametric_avalanche_report(
        PHASE2_PARAMETRIC_AVALANCHE_REPORT_PATH,
        "IDEA-128 - Avalanche Paramétrico da Fase 2",
        "fase 2",
        "Somente fase 2 aplicada diretamente ao bloco; XOR inicial, fase 1 e SUM final não são aplicados",
        "Saída da fase 2 do primeiro plaintext",
        plaintexts,
        threads,
        idea_rounds,
        &user_key,
        &message_nonce,
        first_plaintext,
        first_phase2,
        &result.summary,
        &result.input_summaries,
        &result.output_position_counts,
    );

    println!("IDEA-128 phase 2 parametrized plaintext avalanche report");
    println!("position convention: 0 = most significant bit of the 128-bit block");
    println!("scope: phase 2 only; initial XOR, phase 1 and final SUM are not applied");
    println!("IDEA rounds     : {}", format_idea_round_limit(idea_rounds));
    println!("random user key : {}", format_hex(&user_key));
    println!("message nonce   : {}", format_hex(&message_nonce));
    println!("first plaintext : {}", format_hex(&first_plaintext));
    println!("first phase 2   : {}", format_hex(&first_phase2));
    println!("threads         : {threads}");
    println!("plaintexts      : {plaintexts}");
    println!("flips/plaintext : {BLOCK_BITS}");
    println!("total flips     : {}", result.summary.cases);
    println!("report file     : {PHASE2_PARAMETRIC_AVALANCHE_REPORT_PATH}");
    result.summary.print();
    print_avalanche_output_position_summary(&result.output_position_counts, result.summary.cases);
}

#[test]
#[ignore = "heavy cryptanalysis test: 1,000,000 plaintexts x 128 bit flips"]
fn phase1_idea128_1m_random_plaintexts_single_bit_flip_avalanche_summary() {
    const DEFAULT_PLAINTEXTS: usize = 1_000_000;
    const DEFAULT_THREADS: usize = 8;

    let plaintexts =
        positive_usize_from_env_or_default(PHASE1_AVALANCHE_PLAINTEXTS_ENV, DEFAULT_PLAINTEXTS);
    let threads = positive_usize_from_env_or_default(PHASE1_AVALANCHE_THREADS_ENV, DEFAULT_THREADS);
    let round_control = phase1_idea_round_control_from_env_or_default();
    let repetitions = phase1_avalanche_repetitions_from_env_or_default();

    run_phase1_configurable_avalanche_summary_test(
        plaintexts,
        threads,
        repetitions,
        round_control,
        "phase 1",
        "first phase 1   ",
        "IDEA-128 phase 1 configurable plaintext single-bit avalanche summary",
        "scope: phase 1 only; initial XOR, phase 2 and final SUM are not applied",
    );
}

#[test]
#[ignore = "heavy cryptanalysis test: 1,000,000 plaintexts x 128 bit flips"]
fn phase1_phase2_idea128_1m_random_plaintexts_single_bit_flip_avalanche_summary() {
    const PLAINTEXTS: usize = 1_000_000;
    const THREADS: usize = 8;

    run_parallel_avalanche_summary_test(
        PLAINTEXTS,
        THREADS,
        "phase 1 + phase 2",
        "first phase 1+2 ",
        "IDEA-128 phase 1 + phase 2 1,000,000-plaintext single-bit avalanche summary",
        "scope: phase 1 + phase 2; initial XOR and final SUM are not applied",
        encrypt_phase1_and_phase2_with_instance_subkeys,
    );
}

#[test]
#[ignore = "heavy cryptanalysis test: 1,000,000 plaintexts x 128 bit flips"]
fn phase2_idea128_1m_random_plaintexts_single_bit_flip_avalanche_summary() {
    const DEFAULT_PLAINTEXTS: usize = 1_000_000;
    const DEFAULT_THREADS: usize = 8;

    let plaintexts =
        positive_usize_from_env_or_default(PHASE2_AVALANCHE_PLAINTEXTS_ENV, DEFAULT_PLAINTEXTS);
    let threads = positive_usize_from_env_or_default(PHASE2_AVALANCHE_THREADS_ENV, DEFAULT_THREADS);
    let repetitions = phase2_avalanche_repetitions_from_env_or_default();
    let round_control = phase2_idea_round_control_from_env_or_default();

    run_phase2_configurable_avalanche_summary_test(
        plaintexts,
        threads,
        repetitions,
        round_control,
        "phase 2",
        "first phase 2   ",
        "IDEA-128 phase 2 configurable plaintext single-bit avalanche summary",
        "scope: phase 2 only; initial XOR, phase 1 and final SUM are not applied",
    );
}

#[test]
#[ignore = "heavy key-schedule test: 1,000,000 sequential 512-bit keys x 4 prefix key sizes"]
fn idea128_1m_sequential_prefix_keys_full_schedule_diffusion_report() {
    let keys = positive_usize_from_env_or_default(
        KEY_SCHEDULE_PREFIX_KEYS_ENV,
        KEY_SCHEDULE_PREFIX_DEFAULT_KEYS,
    );
    let threads = positive_usize_from_env_or_default(
        KEY_SCHEDULE_PREFIX_THREADS_ENV,
        KEY_SCHEDULE_PREFIX_DEFAULT_THREADS,
    );
    let comparison_mode = key_schedule_comparison_mode_from_env();

    let result = collect_key_schedule_prefix_diffusion(keys, threads, comparison_mode);

    write_key_schedule_prefix_diffusion_report(
        KEY_SCHEDULE_PREFIX_REPORT_PATH,
        keys,
        threads,
        result.comparison_mode,
        &result.baseline_key,
        result.baseline_size,
        &result.baseline_derived,
        &result.summaries,
        result.pair_summaries.as_ref(),
        &result.global_summary,
    );

    match result.comparison_mode {
        KeyScheduleComparisonMode::Baseline => {
            assert_eq!(
                result.global_summary.comparisons,
                keys * KeyScheduleKeySize::ALL.len() - 1
            );
            assert_eq!(result.summaries[0].comparisons, keys - 1);
            for summary in &result.summaries[1..] {
                assert_eq!(summary.comparisons, keys);
            }
        }
        KeyScheduleComparisonMode::AllPairs => {
            let entries = keys * KeyScheduleKeySize::ALL.len();
            assert_eq!(
                result.global_summary.comparisons,
                entries * (entries - 1) / 2
            );
        }
    }

    println!("IDEA-128 sequential-prefix key-schedule diffusion report");
    println!("comparison mode  : {}", result.comparison_mode.label());
    println!("baseline key index: 0");
    println!("baseline key size : {} bits", result.baseline_size.bits());
    println!("baseline key      : {}", format_hex(&result.baseline_key));
    println!(
        "baseline derived  : {}",
        format_hex(&result.baseline_derived)
    );
    println!("sequential keys   : {keys}");
    println!("key sizes/key     : 4");
    println!("comparisons       : {}", result.global_summary.comparisons);
    println!("derived bytes     : {DERIVED_BYTES}");
    println!("threads           : {threads}");
    println!("report file       : {KEY_SCHEDULE_PREFIX_REPORT_PATH}");
    result.global_summary.print("global");

    for (size, summary) in KeyScheduleKeySize::ALL.iter().zip(result.summaries.iter()) {
        summary.print(size.label());
    }
}

#[test]
#[ignore = "heavy cryptanalysis test: 1,000,000 plaintexts x 128 input-bit flips x 128 output-bit counters"]
fn phase1_idea128_random_key_nonce_1m_plaintexts_position_bias_summary() {
    const PLAINTEXTS: usize = 1_000_000;
    const THREADS: usize = 8;

    let mut user_key = [0; BLOCK_BYTES];
    OsRng.fill_bytes(&mut user_key);

    let mut message_nonce = [0; IDEA128_MESSAGE_NONCE_BYTES];
    OsRng.fill_bytes(&mut message_nonce);

    let instance_subkeys = derive_idea128_128_bit_instance_subkeys(&user_key, &message_nonce);
    let plaintexts_per_thread = PLAINTEXTS / THREADS;
    let extra_plaintexts = PLAINTEXTS % THREADS;
    let handles = (0..THREADS)
        .map(|thread_index| {
            let thread_plaintexts =
                plaintexts_per_thread + usize::from(thread_index < extra_plaintexts);
            let thread_subkeys = instance_subkeys;
            let rng_seed = OsRng.next_u64();

            thread::spawn(move || {
                process_phase1_position_bias_plaintexts(
                    thread_plaintexts,
                    thread_subkeys,
                    thread_index,
                    rng_seed,
                )
            })
        })
        .collect::<Vec<_>>();
    let mut summary = PositionBiasSummary::new();
    let mut first_sample = None;

    for handle in handles {
        let worker = handle
            .join()
            .expect("phase 1 position-bias worker thread must finish successfully");

        if first_sample.is_none() {
            first_sample = worker.first_sample;
        }

        summary.merge(&worker.summary);
    }

    let (first_plaintext, first_phase1) =
        first_sample.expect("at least one worker must process plaintexts");

    println!("first plaintext : {}", format_hex(&first_plaintext));
    println!("first phase 1   : {}", format_hex(&first_phase1));
    println!("IDEA-128 phase 1 random-key position-bias summary");
    println!("position convention: 0 = most significant bit of the 128-bit block");
    println!("scope: phase 1 only; initial XOR, phase 2 and final SUM are not applied");
    println!("random user key : {}", format_hex(&user_key));
    println!("random nonce    : {}", format_hex(&message_nonce));
    println!("threads         : {THREADS}");
    println!("plaintexts      : {PLAINTEXTS}");
    println!("input positions : {BLOCK_BITS}");
    println!("output positions: {BLOCK_BITS}");
    println!("cases/input bit : {}", summary.cases_per_input_bit);
    println!(
        "matrix samples  : {}",
        summary.cases_per_input_bit * BLOCK_BITS * BLOCK_BITS
    );
    summary.print();
}

#[test]
#[ignore = "heavy differential cryptanalysis test: 128 input differences x 1,000,000 plaintext pairs"]
fn phase1_idea128_random_key_nonce_1m_plaintexts_all_single_bit_deltas_differential_summary() {
    const PLAINTEXTS_PER_INPUT_DELTA: usize = 1_000_000;
    const THREADS: usize = 8;

    let mut user_key = [0; BLOCK_BYTES];
    OsRng.fill_bytes(&mut user_key);

    let mut message_nonce = [0; IDEA128_MESSAGE_NONCE_BYTES];
    OsRng.fill_bytes(&mut message_nonce);

    let instance_subkeys = derive_idea128_128_bit_instance_subkeys(&user_key, &message_nonce);
    let mut global_summary = DifferentialSummary::new();
    let mut position_results = Vec::with_capacity(BLOCK_BITS);

    for input_position in 0..BLOCK_BITS {
        let result = collect_phase1_differential_position_summary(
            PLAINTEXTS_PER_INPUT_DELTA,
            THREADS,
            instance_subkeys,
            input_position,
        );

        global_summary.merge(result.summary.clone());
        position_results.push(result);
    }

    write_phase1_differential_position_walk_report(
        PHASE1_DIFFERENTIAL_POSITION_WALK_REPORT_PATH,
        &position_results,
        &global_summary,
        PLAINTEXTS_PER_INPUT_DELTA,
        THREADS,
        &user_key,
        &message_nonce,
    );

    let first_sample = position_results[0]
        .first_sample
        .as_ref()
        .expect("first input position must have a sample");

    println!("first plaintext : {}", format_hex(&first_sample.plaintext));
    println!(
        "first paired    : {}",
        format_hex(&first_sample.paired_plaintext)
    );
    println!("first phase 1   : {}", format_hex(&first_sample.ciphertext));
    println!(
        "first paired c1 : {}",
        format_hex(&first_sample.paired_ciphertext)
    );
    println!(
        "first output dx : {}",
        format_u128_hex(first_sample.output_delta)
    );
    println!("IDEA-128 phase 1 all-single-bit-deltas differential summary");
    println!("position convention: 0 = most significant bit of the 128-bit block");
    println!("scope: phase 1 only; initial XOR, phase 2 and final SUM are not applied");
    println!("random user key : {}", format_hex(&user_key));
    println!("random nonce    : {}", format_hex(&message_nonce));
    println!("input positions : {BLOCK_BITS}");
    println!("threads         : {THREADS}");
    println!("pairs/position  : {PLAINTEXTS_PER_INPUT_DELTA}");
    println!("total pairs     : {}", global_summary.pairs);
    println!("report file     : {PHASE1_DIFFERENTIAL_POSITION_WALK_REPORT_PATH}");
    global_summary.print(None);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyScheduleKeySize {
    Bits128,
    Bits256,
    Bits384,
    Bits512,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyScheduleComparisonMode {
    Baseline,
    AllPairs,
}

impl KeyScheduleComparisonMode {
    fn label(self) -> &'static str {
        match self {
            Self::Baseline => "baseline",
            Self::AllPairs => "all-pairs",
        }
    }

    fn description(self) -> &'static str {
        match self {
            Self::Baseline => "comparação de cada derivação com a primeira derivação",
            Self::AllPairs => "comparação todos-contra-todos entre as derivações geradas",
        }
    }
}

impl KeyScheduleKeySize {
    const ALL: [Self; 4] = [Self::Bits128, Self::Bits256, Self::Bits384, Self::Bits512];

    fn bytes(self) -> usize {
        match self {
            Self::Bits128 => 16,
            Self::Bits256 => 32,
            Self::Bits384 => 48,
            Self::Bits512 => 64,
        }
    }

    fn bits(self) -> u16 {
        (self.bytes() * 8) as u16
    }

    fn derivation_index(self) -> usize {
        match self {
            Self::Bits128 => 0,
            Self::Bits256 => 1,
            Self::Bits384 => 2,
            Self::Bits512 => 3,
        }
    }

    fn hkdf_output_bytes(self) -> usize {
        match self {
            Self::Bits128 => 64,
            Self::Bits256 => 128,
            Self::Bits384 => 256,
            Self::Bits512 => 512,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Bits128 => "128 bits",
            Self::Bits256 => "256 bits",
            Self::Bits384 => "384 bits",
            Self::Bits512 => "512 bits",
        }
    }
}

#[derive(Debug, Clone)]
struct KeySchedulePrefixDiffusionResult {
    comparison_mode: KeyScheduleComparisonMode,
    baseline_key: [u8; KEY_SCHEDULE_KEY_BYTES],
    baseline_size: KeyScheduleKeySize,
    baseline_derived: [u8; DERIVED_BYTES],
    summaries: [KeyScheduleDiffusionSummary; 4],
    pair_summaries: Option<[[KeyScheduleDiffusionSummary; 4]; 4]>,
    global_summary: KeyScheduleDiffusionSummary,
}

#[derive(Debug, Clone)]
struct KeyScheduleDerivedEntry {
    key_size: KeyScheduleKeySize,
    derived: [u8; DERIVED_BYTES],
}

#[derive(Debug, Clone, PartialEq)]
struct KeyScheduleDiffusionSummary {
    comparisons: usize,
    min_changed_bits: usize,
    max_changed_bits: usize,
    changed_bits_sum: usize,
    changed_bits_square_sum: u128,
}

impl KeyScheduleDiffusionSummary {
    fn new() -> Self {
        Self {
            comparisons: 0,
            min_changed_bits: DERIVED_BITS,
            max_changed_bits: 0,
            changed_bits_sum: 0,
            changed_bits_square_sum: 0,
        }
    }

    fn record(&mut self, changed_bits: usize) {
        assert!(changed_bits <= DERIVED_BITS);

        self.comparisons += 1;
        self.min_changed_bits = self.min_changed_bits.min(changed_bits);
        self.max_changed_bits = self.max_changed_bits.max(changed_bits);
        self.changed_bits_sum += changed_bits;
        self.changed_bits_square_sum += (changed_bits * changed_bits) as u128;
    }

    fn merge(&mut self, other: &Self) {
        if other.comparisons == 0 {
            return;
        }

        self.comparisons += other.comparisons;
        self.min_changed_bits = self.min_changed_bits.min(other.min_changed_bits);
        self.max_changed_bits = self.max_changed_bits.max(other.max_changed_bits);
        self.changed_bits_sum += other.changed_bits_sum;
        self.changed_bits_square_sum += other.changed_bits_square_sum;
    }

    fn average_changed_bits(&self) -> f64 {
        self.changed_bits_sum as f64 / self.comparisons as f64
    }

    fn standard_deviation(&self) -> f64 {
        let average = self.average_changed_bits();
        let square_average = self.changed_bits_square_sum as f64 / self.comparisons as f64;

        (square_average - average * average).max(0.0).sqrt()
    }

    fn changed_percent(&self) -> f64 {
        self.average_changed_bits() * 100.0 / DERIVED_BITS as f64
    }

    fn print(&self, label: &str) {
        if self.comparisons == 0 {
            println!("key_schedule_summary {label} comparisons=0");
            return;
        }

        println!(
            "key_schedule_summary {label} comparisons={} min_changed_bits={} max_changed_bits={} average_changed_bits={:.4} stddev_changed_bits={:.4} average_changed_percent={:.4}%",
            self.comparisons,
            self.min_changed_bits,
            self.max_changed_bits,
            self.average_changed_bits(),
            self.standard_deviation(),
            self.changed_percent(),
        );
    }
}

fn collect_key_schedule_prefix_diffusion(
    keys: usize,
    requested_threads: usize,
    comparison_mode: KeyScheduleComparisonMode,
) -> KeySchedulePrefixDiffusionResult {
    match comparison_mode {
        KeyScheduleComparisonMode::Baseline => {
            collect_key_schedule_prefix_baseline_diffusion(keys, requested_threads)
        }
        KeyScheduleComparisonMode::AllPairs => {
            collect_key_schedule_prefix_all_pairs_diffusion(keys, requested_threads)
        }
    }
}

fn collect_key_schedule_prefix_baseline_diffusion(
    keys: usize,
    requested_threads: usize,
) -> KeySchedulePrefixDiffusionResult {
    let baseline_key = sequential_512_bit_key(0);
    let baseline_size = KeyScheduleKeySize::Bits128;
    let baseline_derived =
        derive_idea128_schedule_bytes(&baseline_key[..baseline_size.bytes()], baseline_size);
    let threads = requested_threads.min(keys).max(1);
    let keys_per_thread = keys / threads;
    let extra_keys = keys % threads;
    let handles = (0..threads)
        .map(|thread_index| {
            let start = thread_index * keys_per_thread + thread_index.min(extra_keys);
            let len = keys_per_thread + usize::from(thread_index < extra_keys);
            let end = start + len;
            let thread_baseline = baseline_derived;

            thread::spawn(move || process_key_schedule_prefix_range(start, end, thread_baseline))
        })
        .collect::<Vec<_>>();
    let mut summaries = std::array::from_fn(|_| KeyScheduleDiffusionSummary::new());
    let mut global_summary = KeyScheduleDiffusionSummary::new();

    for handle in handles {
        let worker = handle
            .join()
            .expect("key-schedule prefix worker thread must finish successfully");

        for (target, source) in summaries.iter_mut().zip(worker.iter()) {
            target.merge(source);
            global_summary.merge(source);
        }
    }

    KeySchedulePrefixDiffusionResult {
        comparison_mode: KeyScheduleComparisonMode::Baseline,
        baseline_key,
        baseline_size,
        baseline_derived,
        summaries,
        pair_summaries: None,
        global_summary,
    }
}

fn collect_key_schedule_prefix_all_pairs_diffusion(
    keys: usize,
    requested_threads: usize,
) -> KeySchedulePrefixDiffusionResult {
    let baseline_key = sequential_512_bit_key(0);
    let baseline_size = KeyScheduleKeySize::Bits128;
    let baseline_derived =
        derive_idea128_schedule_bytes(&baseline_key[..baseline_size.bytes()], baseline_size);
    let entries = collect_key_schedule_derived_entries(keys);
    let threads = requested_threads.min(entries.len()).max(1);
    let left_indices_per_thread = entries.len() / threads;
    let extra_left_indices = entries.len() % threads;
    let handles = (0..threads)
        .map(|thread_index| {
            let start =
                thread_index * left_indices_per_thread + thread_index.min(extra_left_indices);
            let len = left_indices_per_thread + usize::from(thread_index < extra_left_indices);
            let end = start + len;
            let thread_entries = entries.clone();

            thread::spawn(move || {
                process_key_schedule_prefix_all_pairs_range(start, end, thread_entries)
            })
        })
        .collect::<Vec<_>>();
    let mut pair_summaries =
        std::array::from_fn(|_| std::array::from_fn(|_| KeyScheduleDiffusionSummary::new()));
    let mut global_summary = KeyScheduleDiffusionSummary::new();

    for handle in handles {
        let worker = handle
            .join()
            .expect("key-schedule all-pairs worker thread must finish successfully");

        for (target_row, source_row) in pair_summaries.iter_mut().zip(worker.iter()) {
            for (target, source) in target_row.iter_mut().zip(source_row.iter()) {
                target.merge(source);
                global_summary.merge(source);
            }
        }
    }

    let summaries = std::array::from_fn(|size_index| {
        let mut summary = KeyScheduleDiffusionSummary::new();

        for other_index in 0..KeyScheduleKeySize::ALL.len() {
            let (row, column) = ordered_pair_indices(size_index, other_index);
            summary.merge(&pair_summaries[row][column]);
        }

        summary
    });

    KeySchedulePrefixDiffusionResult {
        comparison_mode: KeyScheduleComparisonMode::AllPairs,
        baseline_key,
        baseline_size,
        baseline_derived,
        summaries,
        pair_summaries: Some(pair_summaries),
        global_summary,
    }
}

fn collect_key_schedule_derived_entries(keys: usize) -> Vec<KeyScheduleDerivedEntry> {
    let mut entries = Vec::with_capacity(keys * KeyScheduleKeySize::ALL.len());

    for key_index in 0..keys {
        let full_key = sequential_512_bit_key(key_index);

        for key_size in KeyScheduleKeySize::ALL {
            entries.push(KeyScheduleDerivedEntry {
                key_size,
                derived: derive_idea128_schedule_bytes(&full_key[..key_size.bytes()], key_size),
            });
        }
    }

    entries
}

fn process_key_schedule_prefix_all_pairs_range(
    start: usize,
    end: usize,
    entries: Vec<KeyScheduleDerivedEntry>,
) -> [[KeyScheduleDiffusionSummary; 4]; 4] {
    let mut pair_summaries =
        std::array::from_fn(|_| std::array::from_fn(|_| KeyScheduleDiffusionSummary::new()));

    for left_index in start..end {
        for right_index in left_index + 1..entries.len() {
            let left = &entries[left_index];
            let right = &entries[right_index];
            let (row, column) = ordered_pair_indices(
                left.key_size.derivation_index(),
                right.key_size.derivation_index(),
            );
            let changed_bits = differing_bits(&left.derived, &right.derived);
            pair_summaries[row][column].record(changed_bits);
        }
    }

    pair_summaries
}

fn ordered_pair_indices(left: usize, right: usize) -> (usize, usize) {
    if left <= right {
        (left, right)
    } else {
        (right, left)
    }
}

fn process_key_schedule_prefix_range(
    start: usize,
    end: usize,
    baseline_derived: [u8; DERIVED_BYTES],
) -> [KeyScheduleDiffusionSummary; 4] {
    let mut summaries = std::array::from_fn(|_| KeyScheduleDiffusionSummary::new());

    for key_index in start..end {
        let full_key = sequential_512_bit_key(key_index);

        for (size_index, key_size) in KeyScheduleKeySize::ALL.iter().copied().enumerate() {
            if key_index == 0 && key_size == KeyScheduleKeySize::Bits128 {
                continue;
            }

            let derived = derive_idea128_schedule_bytes(&full_key[..key_size.bytes()], key_size);
            let changed_bits = differing_bits(&baseline_derived, &derived);
            summaries[size_index].record(changed_bits);
        }
    }

    summaries
}

fn sequential_512_bit_key(index: usize) -> [u8; KEY_SCHEDULE_KEY_BYTES] {
    let mut key = [0; KEY_SCHEDULE_KEY_BYTES];
    key[..8].copy_from_slice(&(index as u64).to_be_bytes());
    key
}

fn derive_idea128_schedule_bytes(
    user_key: &[u8],
    key_size: KeyScheduleKeySize,
) -> [u8; DERIVED_BYTES] {
    assert_eq!(user_key.len(), key_size.bytes());

    let message_nonce = [0; IDEA128_MESSAGE_NONCE_BYTES];
    let mut hkdf_input = Vec::with_capacity(user_key.len() + message_nonce.len());
    hkdf_input.extend_from_slice(user_key);
    hkdf_input.extend_from_slice(&message_nonce);

    let salt = sha3_256_from_hex_digits(PI_HEX_DIGIT_WINDOWS[key_size.derivation_index()]);
    let info_digest =
        sha3_256_from_hex_digits(EULER_HEX_DIGIT_WINDOWS[key_size.derivation_index()]);
    let mut info = [0; HKDF_INFO_BYTES];
    info[..HKDF_DIGEST_BYTES].copy_from_slice(&info_digest);
    info[HKDF_DIGEST_BYTES..].copy_from_slice(&key_size.bits().to_be_bytes());

    let mut shake_seed = vec![0; key_size.hkdf_output_bytes()];
    let hkdf = Hkdf::<Sha512>::new(Some(&salt), &hkdf_input);
    hkdf.expand(&info, &mut shake_seed)
        .expect("HKDF-SHA-512 expansion for IDEA-128 key schedule should not fail");

    let mut derived = [0; DERIVED_BYTES];
    let mut shake = Shake256::default();
    DigestUpdate::update(&mut shake, &shake_seed);
    shake.finalize_xof().read(&mut derived);
    derived
}

fn differing_bits(left: &[u8; DERIVED_BYTES], right: &[u8; DERIVED_BYTES]) -> usize {
    left.iter()
        .zip(right)
        .map(|(left, right)| (left ^ right).count_ones() as usize)
        .sum()
}

fn write_key_schedule_prefix_diffusion_report(
    path: &str,
    keys: usize,
    threads: usize,
    comparison_mode: KeyScheduleComparisonMode,
    baseline_key: &[u8; KEY_SCHEDULE_KEY_BYTES],
    baseline_size: KeyScheduleKeySize,
    baseline_derived: &[u8; DERIVED_BYTES],
    summaries: &[KeyScheduleDiffusionSummary; 4],
    pair_summaries: Option<&[[KeyScheduleDiffusionSummary; 4]; 4]>,
    global_summary: &KeyScheduleDiffusionSummary,
) {
    create_dir_all("target/cryptanalysis").expect("cryptanalysis report directory must be created");

    let file = File::create(path).expect("key-schedule prefix report file must be created");
    let mut writer = BufWriter::new(file);

    writeln!(
        writer,
        r##"<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>IDEA-128 - Difusão do escalonamento com chaves prefixo</title>
<style>
:root {{
    color-scheme: light;
    --bg: #f6f7f9;
    --panel: #ffffff;
    --text: #18202a;
    --muted: #5c6673;
    --line: #d9dee7;
    --head: #edf1f7;
    --accent: #1d6fd8;
    --code: #f0f3f8;
}}
* {{ box-sizing: border-box; }}
body {{
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    line-height: 1.45;
}}
main {{
    width: min(1280px, calc(100vw - 32px));
    margin: 0 auto;
    padding: 24px 0 48px;
}}
h1, h2 {{ margin: 0 0 12px; line-height: 1.2; }}
h1 {{ font-size: 28px; }}
h2 {{ font-size: 20px; margin-top: 28px; }}
p {{ margin: 0 0 14px; color: var(--muted); }}
code {{
    background: var(--code);
    border: 1px solid var(--line);
    border-radius: 4px;
    padding: 1px 5px;
    font-family: ui-monospace, SFMono-Regular, Consolas, "Liberation Mono", monospace;
    font-size: 0.94em;
    overflow-wrap: anywhere;
}}
.panel {{
    background: var(--panel);
    border: 1px solid var(--line);
    border-radius: 8px;
    padding: 16px;
    margin-top: 16px;
    box-shadow: 0 1px 2px rgb(0 0 0 / 0.04);
}}
.table-wrap {{
    border: 1px solid var(--line);
    border-radius: 8px;
    overflow: auto;
    background: var(--panel);
}}
table {{
    border-collapse: separate;
    border-spacing: 0;
    width: 100%;
    min-width: 920px;
    font-size: 13px;
}}
th, td {{
    border-right: 1px solid var(--line);
    border-bottom: 1px solid var(--line);
    padding: 8px 10px;
    text-align: right;
    white-space: nowrap;
}}
th {{
    background: var(--head);
    color: #243044;
    font-weight: 650;
}}
td.text, th.text {{ text-align: left; }}
tbody tr:nth-child(even) td {{ background: #fafbfc; }}
.metadata th {{ text-align: left; width: 300px; }}
.metadata td {{ text-align: left; white-space: normal; }}
</style>
</head>
<body>
<main>
<h1>IDEA-128 - Difusão do escalonamento com chaves prefixo</h1>
<p>O teste gera chaves sequenciais de 512 bits no intervalo <code>0..{keys}</code>. Para cada chave, usa os prefixos de 128, 256 e 384 bits e a chave completa de 512 bits. O material comparado é a saída integral do escalonamento: <code>{DERIVED_BYTES}</code> bytes, ou <code>{DERIVED_BITS}</code> bits. Modo de comparação: <code>{}</code>.</p>
<section class="panel">
<h2>Metadados</h2>
<div class="table-wrap">
<table class="metadata">
<tbody>
<tr><th>Modo de comparação</th><td>{}</td></tr>
<tr><th>Chave base comparada</th><td>índice sequencial <code>0</code>, tamanho <code>{}</code></td></tr>
<tr><th>Chave 512 bits de origem</th><td><code>{}</code></td></tr>
<tr><th>Material derivado base</th><td><code>{}</code></td></tr>
<tr><th>Nonce de mensagem usado na derivação</th><td><code>{}</code></td></tr>
<tr><th>Codificação da sequência</th><td>o índice <code>u64</code> é gravado nos primeiros 8 bytes da chave de 512 bits em big-endian; os bytes restantes ficam em zero</td></tr>
<tr><th>Escalonamento</th><td>HKDF-SHA-512 seguido de SHAKE-256, com domínios por tamanho de chave usando janelas de PI no salt e de Euler no info</td></tr>
<tr><th>Chaves sequenciais de 512 bits</th><td><code>{keys}</code></td></tr>
<tr><th>Tamanhos por chave</th><td><code>128, 256, 384, 512 bits</code></td></tr>
<tr><th>Comparações efetivas</th><td><code>{}</code></td></tr>
<tr><th>Threads solicitadas</th><td><code>{threads}</code></td></tr>
</tbody>
</table>
</div>
</section>
<section class="panel">
<h2>Resultados</h2>
<div class="table-wrap">
<table>
<thead>
<tr>
<th class="text">Grupo</th>
<th>Comparações</th>
<th>Bits comparados</th>
<th>Mínimo diferente</th>
<th>Máximo diferente</th>
<th>Média diferente</th>
<th>Desvio padrão</th>
<th>Média %</th>
</tr>
</thead>
<tbody>
"##,
        comparison_mode.label(),
        comparison_mode.description(),
        baseline_size.label(),
        format_hex(baseline_key),
        format_hex(baseline_derived),
        format_hex(&[0; IDEA128_MESSAGE_NONCE_BYTES]),
        global_summary.comparisons
    )
    .expect("key-schedule report header must be written");

    for (size, summary) in KeyScheduleKeySize::ALL.iter().zip(summaries.iter()) {
        write_key_schedule_prefix_summary_row(&mut writer, size.label(), summary);
    }

    write_key_schedule_prefix_summary_row(&mut writer, "Todos os tamanhos", global_summary);

    if let Some(pair_summaries) = pair_summaries {
        writeln!(
            writer,
            r#"</tbody>
</table>
</div>
</section>
<section class="panel">
<h2>Combinações de tamanhos</h2>
<div class="table-wrap">
<table>
<thead>
<tr>
<th class="text">Combinação</th>
<th>Comparações</th>
<th>Bits comparados</th>
<th>Mínimo diferente</th>
<th>Máximo diferente</th>
<th>Média diferente</th>
<th>Desvio padrão</th>
<th>Média %</th>
</tr>
</thead>
<tbody>"#
        )
        .expect("all-pairs table header must be written");

        for row in 0..KeyScheduleKeySize::ALL.len() {
            for column in row..KeyScheduleKeySize::ALL.len() {
                let label = format!(
                    "{} x {}",
                    KeyScheduleKeySize::ALL[row].label(),
                    KeyScheduleKeySize::ALL[column].label()
                );
                write_key_schedule_prefix_summary_row(
                    &mut writer,
                    &label,
                    &pair_summaries[row][column],
                );
            }
        }
    }

    writeln!(
        writer,
        r#"</tbody>
</table>
</div>
</section>
</main>
</body>
</html>"#
    )
    .expect("key-schedule report footer must be written");
}

fn write_key_schedule_prefix_summary_row(
    writer: &mut BufWriter<File>,
    label: &str,
    summary: &KeyScheduleDiffusionSummary,
) {
    if summary.comparisons == 0 {
        writeln!(
            writer,
            r#"<tr><td class="text">{label}</td><td>0</td><td>{DERIVED_BITS}</td><td>-</td><td>-</td><td>-</td><td>-</td><td>-</td></tr>"#,
        )
        .expect("empty key-schedule summary row must be written");
        return;
    }

    writeln!(
        writer,
        r#"<tr><td class="text">{label}</td><td>{}</td><td>{DERIVED_BITS}</td><td>{}</td><td>{}</td><td>{:.4}</td><td>{:.4}</td><td>{:.4}</td></tr>"#,
        summary.comparisons,
        summary.min_changed_bits,
        summary.max_changed_bits,
        summary.average_changed_bits(),
        summary.standard_deviation(),
        summary.changed_percent(),
    )
    .expect("key-schedule summary row must be written");
}

fn run_parallel_avalanche_summary_test(
    plaintexts: usize,
    threads: usize,
    scope_label: &str,
    first_output_label: &str,
    title: &str,
    scope_description: &str,
    transform: fn([u8; BLOCK_BYTES], &[[u16; IDEA_SUBKEYS]; IDEA_INSTANCES]) -> [u8; BLOCK_BYTES],
) {
    let mut user_key = [0; BLOCK_BYTES];
    OsRng.fill_bytes(&mut user_key);

    let mut message_nonce = [0; IDEA128_MESSAGE_NONCE_BYTES];
    OsRng.fill_bytes(&mut message_nonce);

    let instance_subkeys = derive_idea128_128_bit_instance_subkeys(&user_key, &message_nonce);
    let mut summary = AvalancheSummary::new();
    let plaintexts_per_thread = plaintexts / threads;
    let extra_plaintexts = plaintexts % threads;
    let handles = (0..threads)
        .map(|thread_index| {
            let thread_plaintexts =
                plaintexts_per_thread + usize::from(thread_index < extra_plaintexts);
            let thread_subkeys = instance_subkeys;

            thread::spawn(move || {
                process_avalanche_plaintexts(
                    thread_plaintexts,
                    thread_subkeys,
                    thread_index,
                    transform,
                )
            })
        })
        .collect::<Vec<_>>();
    let mut first_sample = None;

    for handle in handles {
        let worker = handle
            .join()
            .expect("phase 1 avalanche worker thread must finish successfully");

        if first_sample.is_none() {
            first_sample = worker.first_sample;
        }

        summary.merge(&worker.summary);
    }

    let (first_plaintext, first_phase1) =
        first_sample.expect("at least one worker must process plaintexts");
    println!("first plaintext : {}", format_hex(&first_plaintext));
    println!("{first_output_label}: {}", format_hex(&first_phase1));

    println!("{title}");
    println!("position convention: 0 = most significant bit of the 128-bit block");
    println!("{scope_description}");
    println!("random user key : {}", format_hex(&user_key));
    println!("message nonce   : {}", format_hex(&message_nonce));
    println!("transform       : {scope_label}");
    println!("threads         : {threads}");
    println!("plaintexts      : {plaintexts}");
    println!("flips/plaintext : {BLOCK_BITS}");
    println!("total flips     : {}", summary.cases);
    summary.print();
}

fn run_phase1_configurable_avalanche_summary_test(
    plaintexts: usize,
    threads: usize,
    repetitions: usize,
    round_control: Phase1IdeaRoundControl,
    scope_label: &str,
    first_output_label: &str,
    title: &str,
    scope_description: &str,
) {
    let labels = phase1_avalanche_report_labels();
    let mut combined_summary = AvalancheSummary::new();
    let mut results = Vec::with_capacity(repetitions);

    for run_index in 1..=repetitions {
        let report_path =
            numbered_html_report_path(PHASE1_1M_AVALANCHE_SUMMARY_REPORT_PATH, run_index);
        let result = run_phase1_configurable_avalanche_summary_once(
            plaintexts,
            threads,
            repetitions,
            run_index,
            &report_path,
            round_control,
            scope_label,
            first_output_label,
            title,
            scope_description,
            labels,
        );

        combined_summary.merge(&result.summary);
        results.push(result);
    }

    if repetitions > 1 {
        write_avalanche_average_report(
            PHASE1_1M_AVALANCHE_AVERAGE_REPORT_PATH,
            title,
            scope_label,
            scope_description,
            plaintexts,
            threads,
            repetitions,
            round_control,
            &results,
            &combined_summary,
            labels,
        );

        println!("average report file: {PHASE1_1M_AVALANCHE_AVERAGE_REPORT_PATH}");
        println!("combined summary across {repetitions} runs");
        combined_summary.print();
    }
}

fn run_phase1_configurable_avalanche_summary_once(
    plaintexts: usize,
    threads: usize,
    repetitions: usize,
    run_index: usize,
    report_path: &str,
    round_control: Phase1IdeaRoundControl,
    scope_label: &str,
    first_output_label: &str,
    title: &str,
    scope_description: &str,
    labels: AvalancheReportLabels<'_>,
) -> AvalancheRunResult {
    let mut user_key = [0; BLOCK_BYTES];
    OsRng.fill_bytes(&mut user_key);

    let mut message_nonce = [0; IDEA128_MESSAGE_NONCE_BYTES];
    OsRng.fill_bytes(&mut message_nonce);

    let instance_subkeys = derive_idea128_128_bit_instance_subkeys(&user_key, &message_nonce);
    let mut summary = AvalancheSummary::new();
    let plaintexts_per_thread = plaintexts / threads;
    let extra_plaintexts = plaintexts % threads;
    let handles = (0..threads)
        .map(|thread_index| {
            let thread_plaintexts =
                plaintexts_per_thread + usize::from(thread_index < extra_plaintexts);
            let thread_subkeys = instance_subkeys;
            let rng_seed = OsRng.next_u64();

            thread::spawn(move || {
                process_phase1_configurable_avalanche_plaintexts(
                    thread_plaintexts,
                    thread_subkeys,
                    round_control,
                    thread_index,
                    rng_seed,
                )
            })
        })
        .collect::<Vec<_>>();
    let mut first_sample = None;

    for handle in handles {
        let worker = handle
            .join()
            .expect("phase 1 configurable avalanche worker thread must finish successfully");

        if first_sample.is_none() {
            first_sample = worker.first_sample;
        }

        summary.merge(&worker.summary);
    }

    let (first_plaintext, first_phase1) =
        first_sample.expect("at least one worker must process plaintexts");

    write_parallel_avalanche_summary_report(
        report_path,
        title,
        scope_label,
        scope_description,
        first_output_label,
        plaintexts,
        threads,
        repetitions,
        run_index,
        round_control,
        labels,
        &user_key,
        &message_nonce,
        first_plaintext,
        first_phase1,
        &summary,
    );

    println!("run             : {run_index:03}/{repetitions:03}");
    println!("first plaintext : {}", format_hex(&first_plaintext));
    println!("{first_output_label}: {}", format_hex(&first_phase1));

    println!("{title}");
    println!("position convention: 0 = most significant bit of the 128-bit block");
    println!("{scope_description}");
    println!("random user key : {}", format_hex(&user_key));
    println!("message nonce   : {}", format_hex(&message_nonce));
    println!("transform       : {scope_label}");
    println!("threads         : {threads}");
    println!("plaintexts      : {plaintexts}");
    println!("threads env     : {PHASE1_AVALANCHE_THREADS_ENV}={threads}");
    println!("plaintexts env  : {PHASE1_AVALANCHE_PLAINTEXTS_ENV}={plaintexts}");
    println!("flips/plaintext : {BLOCK_BITS}");
    println!("total flips     : {}", summary.cases);
    println!("round control   : {}", round_control.format_vector());
    println!(
        "round control env: {PHASE1_AVALANCHE_ROUND_CONTROL_ENV}={}",
        round_control.format_env_value()
    );
    println!("report file     : {report_path}");
    summary.print();

    AvalancheRunResult {
        run_index,
        report_path: report_path.to_string(),
        user_key,
        message_nonce,
        first_plaintext,
        first_output: first_phase1,
        summary,
    }
}

fn run_phase2_configurable_avalanche_summary_test(
    plaintexts: usize,
    threads: usize,
    repetitions: usize,
    round_control: Phase1IdeaRoundControl,
    scope_label: &str,
    first_output_label: &str,
    title: &str,
    scope_description: &str,
) {
    let labels = phase2_avalanche_report_labels();
    let mut combined_summary = AvalancheSummary::new();
    let mut results = Vec::with_capacity(repetitions);

    for run_index in 1..=repetitions {
        let report_path =
            numbered_html_report_path(PHASE2_1M_AVALANCHE_SUMMARY_REPORT_PATH, run_index);
        let result = run_phase2_configurable_avalanche_summary_once(
            plaintexts,
            threads,
            repetitions,
            run_index,
            &report_path,
            round_control,
            scope_label,
            first_output_label,
            title,
            scope_description,
            labels,
        );

        combined_summary.merge(&result.summary);
        results.push(result);
    }

    if repetitions > 1 {
        write_avalanche_average_report(
            PHASE2_1M_AVALANCHE_AVERAGE_REPORT_PATH,
            title,
            scope_label,
            scope_description,
            plaintexts,
            threads,
            repetitions,
            round_control,
            &results,
            &combined_summary,
            labels,
        );

        println!("average report file: {PHASE2_1M_AVALANCHE_AVERAGE_REPORT_PATH}");
        println!("combined summary across {repetitions} runs");
        combined_summary.print();
    }
}

fn run_phase2_configurable_avalanche_summary_once(
    plaintexts: usize,
    threads: usize,
    repetitions: usize,
    run_index: usize,
    report_path: &str,
    round_control: Phase1IdeaRoundControl,
    scope_label: &str,
    first_output_label: &str,
    title: &str,
    scope_description: &str,
    labels: AvalancheReportLabels<'_>,
) -> AvalancheRunResult {
    let mut user_key = [0; BLOCK_BYTES];
    OsRng.fill_bytes(&mut user_key);

    let mut message_nonce = [0; IDEA128_MESSAGE_NONCE_BYTES];
    OsRng.fill_bytes(&mut message_nonce);

    let instance_subkeys = derive_idea128_128_bit_instance_subkeys(&user_key, &message_nonce);
    let mut summary = AvalancheSummary::new();
    let plaintexts_per_thread = plaintexts / threads;
    let extra_plaintexts = plaintexts % threads;
    let handles = (0..threads)
        .map(|thread_index| {
            let thread_plaintexts =
                plaintexts_per_thread + usize::from(thread_index < extra_plaintexts);
            let thread_subkeys = instance_subkeys;
            let rng_seed = OsRng.next_u64();

            thread::spawn(move || {
                process_phase2_configurable_avalanche_plaintexts(
                    thread_plaintexts,
                    thread_subkeys,
                    round_control,
                    thread_index,
                    rng_seed,
                )
            })
        })
        .collect::<Vec<_>>();
    let mut first_sample = None;

    for handle in handles {
        let worker = handle
            .join()
            .expect("phase 2 configurable avalanche worker thread must finish successfully");

        if first_sample.is_none() {
            first_sample = worker.first_sample;
        }

        summary.merge(&worker.summary);
    }

    let (first_plaintext, first_phase2) =
        first_sample.expect("at least one worker must process plaintexts");

    write_parallel_avalanche_summary_report(
        report_path,
        title,
        scope_label,
        scope_description,
        first_output_label,
        plaintexts,
        threads,
        repetitions,
        run_index,
        round_control,
        labels,
        &user_key,
        &message_nonce,
        first_plaintext,
        first_phase2,
        &summary,
    );

    println!("run             : {run_index:03}/{repetitions:03}");
    println!("first plaintext : {}", format_hex(&first_plaintext));
    println!("{first_output_label}: {}", format_hex(&first_phase2));

    println!("{title}");
    println!("position convention: 0 = most significant bit of the 128-bit block");
    println!("{scope_description}");
    println!("random user key : {}", format_hex(&user_key));
    println!("message nonce   : {}", format_hex(&message_nonce));
    println!("transform       : {scope_label}");
    println!("threads         : {threads}");
    println!("plaintexts      : {plaintexts}");
    println!("threads env     : {PHASE2_AVALANCHE_THREADS_ENV}={threads}");
    println!("plaintexts env  : {PHASE2_AVALANCHE_PLAINTEXTS_ENV}={plaintexts}");
    println!("flips/plaintext : {BLOCK_BITS}");
    println!("total flips     : {}", summary.cases);
    println!("round control   : {}", round_control.format_vector());
    println!(
        "round control env: {PHASE2_AVALANCHE_ROUND_CONTROL_ENV}={}",
        round_control.format_env_value()
    );
    println!("report file     : {report_path}");
    summary.print();

    AvalancheRunResult {
        run_index,
        report_path: report_path.to_string(),
        user_key,
        message_nonce,
        first_plaintext,
        first_output: first_phase2,
        summary,
    }
}

fn collect_parametric_avalanche_summary(
    plaintexts: usize,
    threads: usize,
    idea_rounds: usize,
    instance_subkeys: [[u16; IDEA_SUBKEYS]; IDEA_INSTANCES],
    transform: fn(
        [u8; BLOCK_BYTES],
        &[[u16; IDEA_SUBKEYS]; IDEA_INSTANCES],
        usize,
    ) -> [u8; BLOCK_BYTES],
) -> ParametricAvalancheResult {
    let plaintexts_per_thread = plaintexts / threads;
    let extra_plaintexts = plaintexts % threads;
    let handles = (0..threads)
        .map(|thread_index| {
            let thread_plaintexts =
                plaintexts_per_thread + usize::from(thread_index < extra_plaintexts);
            let thread_subkeys = instance_subkeys;
            let rng_seed = OsRng.next_u64();

            thread::spawn(move || {
                process_parametric_avalanche_plaintexts(
                    thread_plaintexts,
                    thread_subkeys,
                    idea_rounds,
                    thread_index,
                    rng_seed,
                    transform,
                )
            })
        })
        .collect::<Vec<_>>();
    let mut summary = AvalancheSummary::new();
    let mut input_summaries = (0..BLOCK_BITS)
        .map(|_| AvalancheSummary::new())
        .collect::<Vec<_>>();
    let mut output_position_counts = [0; BLOCK_BITS];
    let mut first_sample = None;

    for handle in handles {
        let worker = handle
            .join()
            .expect("parametric avalanche worker thread must finish successfully");

        if first_sample.is_none() {
            first_sample = worker.first_sample;
        }

        summary.merge(&worker.summary);

        for (target, source) in input_summaries
            .iter_mut()
            .zip(worker.input_summaries.iter())
        {
            target.merge(source);
        }

        for (target, source) in output_position_counts
            .iter_mut()
            .zip(worker.output_position_counts)
        {
            *target += source;
        }
    }

    ParametricAvalancheResult {
        summary,
        input_summaries,
        output_position_counts,
        first_sample,
    }
}

fn process_parametric_avalanche_plaintexts(
    plaintexts: usize,
    instance_subkeys: [[u16; IDEA_SUBKEYS]; IDEA_INSTANCES],
    idea_rounds: usize,
    thread_index: usize,
    rng_seed: u64,
    transform: fn(
        [u8; BLOCK_BYTES],
        &[[u16; IDEA_SUBKEYS]; IDEA_INSTANCES],
        usize,
    ) -> [u8; BLOCK_BYTES],
) -> ParametricAvalancheWorkerResult {
    let mut summary = AvalancheSummary::new();
    let mut input_summaries = (0..BLOCK_BITS)
        .map(|_| AvalancheSummary::new())
        .collect::<Vec<_>>();
    let mut output_position_counts = [0; BLOCK_BITS];
    let mut first_sample = None;
    let mut rng = StdRng::seed_from_u64(rng_seed);

    for plaintext_index in 0..plaintexts {
        let mut plaintext = [0; BLOCK_BYTES];
        rng.fill_bytes(&mut plaintext);

        let baseline_ciphertext = transform(plaintext, &instance_subkeys, idea_rounds);
        let mut plaintext_changed_sum = 0;

        for flipped_position in 0..BLOCK_BITS {
            let mutated_plaintext = flip_bit_zero_based(plaintext, flipped_position);
            let mutated_ciphertext = transform(mutated_plaintext, &instance_subkeys, idea_rounds);
            let difference =
                u128::from_be_bytes(baseline_ciphertext) ^ u128::from_be_bytes(mutated_ciphertext);
            let changed_bits = difference.count_ones() as usize;

            assert_ne!(mutated_plaintext, plaintext);
            assert_ne!(mutated_ciphertext, baseline_ciphertext);
            assert!(changed_bits > 0);

            summary.record(changed_bits);
            input_summaries[flipped_position].record(changed_bits);
            plaintext_changed_sum += changed_bits;
            record_output_position_counts(&mut output_position_counts, difference);
        }

        let plaintext_average = plaintext_changed_sum as f64 / BLOCK_BITS as f64;
        summary.record_plaintext_average(plaintext_average);

        if thread_index == 0 && plaintext_index == 0 {
            first_sample = Some((plaintext, baseline_ciphertext));
        }
    }

    ParametricAvalancheWorkerResult {
        summary,
        input_summaries,
        output_position_counts,
        first_sample,
    }
}

fn write_parametric_avalanche_report(
    path: &str,
    title: &str,
    phase_label: &str,
    scope_description: &str,
    first_output_label: &str,
    plaintexts: usize,
    threads: usize,
    idea_rounds: usize,
    user_key: &[u8; BLOCK_BYTES],
    message_nonce: &[u8; IDEA128_MESSAGE_NONCE_BYTES],
    first_plaintext: [u8; BLOCK_BYTES],
    first_phase1: [u8; BLOCK_BYTES],
    summary: &AvalancheSummary,
    input_summaries: &[AvalancheSummary],
    output_position_counts: &[usize; BLOCK_BITS],
) {
    create_dir_all("target/cryptanalysis").expect("cryptanalysis report directory must be created");

    let file = File::create(path).expect("parametric avalanche report file must be created");
    let mut writer = BufWriter::new(file);
    let output_position_summary =
        avalanche_output_position_summary_values(output_position_counts, summary.cases);

    writeln!(
        writer,
        r##"<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{}</title>
<style>
:root {{
    color-scheme: light;
    --bg: #f6f7f9;
    --panel: #ffffff;
    --text: #18202a;
    --muted: #5c6673;
    --line: #d9dee7;
    --head: #edf1f7;
    --accent: #1d6fd8;
    --code: #f0f3f8;
}}
* {{ box-sizing: border-box; }}
body {{
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    line-height: 1.45;
}}
main {{
    width: min(1480px, calc(100vw - 32px));
    margin: 0 auto;
    padding: 24px 0 48px;
}}
h1, h2 {{ margin: 0 0 12px; line-height: 1.2; }}
h1 {{ font-size: 28px; }}
h2 {{ font-size: 20px; margin-top: 28px; }}
p {{ margin: 0 0 14px; color: var(--muted); }}
code {{
    background: var(--code);
    border: 1px solid var(--line);
    border-radius: 4px;
    padding: 1px 5px;
    font-family: ui-monospace, SFMono-Regular, Consolas, "Liberation Mono", monospace;
    font-size: 0.94em;
}}
.panel {{
    background: var(--panel);
    border: 1px solid var(--line);
    border-radius: 8px;
    padding: 16px;
    margin-top: 16px;
    box-shadow: 0 1px 2px rgb(0 0 0 / 0.04);
}}
.table-wrap {{
    border: 1px solid var(--line);
    border-radius: 8px;
    overflow: auto;
    max-height: 72vh;
    background: var(--panel);
}}
.table-wrap.compact {{ max-height: 420px; }}
table {{
    border-collapse: separate;
    border-spacing: 0;
    width: max-content;
    min-width: 100%;
    font-size: 13px;
}}
th, td {{
    border-right: 1px solid var(--line);
    border-bottom: 1px solid var(--line);
    padding: 7px 9px;
    text-align: right;
    white-space: nowrap;
}}
th {{
    position: sticky;
    top: 0;
    z-index: 2;
    background: var(--head);
    color: #243044;
    font-weight: 650;
}}
td.text, th.text {{ text-align: left; }}
tbody tr:nth-child(even) td {{ background: #fafbfc; }}
tbody tr:hover td {{ background: #eef6ff; }}
.metadata th {{ text-align: left; width: 270px; }}
.metadata td {{ text-align: left; white-space: normal; }}
.toolbar {{
    display: flex;
    gap: 10px;
    align-items: center;
    margin: 10px 0;
    flex-wrap: wrap;
}}
.toolbar input {{
    width: min(420px, 100%);
    border: 1px solid var(--line);
    border-radius: 6px;
    padding: 8px 10px;
    font: inherit;
}}
.hint {{ font-size: 13px; color: var(--muted); }}
.nav {{
    display: flex;
    gap: 8px;
    flex-wrap: wrap;
    margin-top: 14px;
}}
.nav a {{
    color: var(--accent);
    text-decoration: none;
    border: 1px solid var(--line);
    background: var(--panel);
    border-radius: 6px;
    padding: 6px 9px;
}}
.nav a:hover {{ border-color: var(--accent); }}
</style>
</head>
<body>
<main>
<h1>{}</h1>
<p>Este relatório executa o mesmo raciocínio do teste de avalanche de um único plaintext, mas para vários plaintexts aleatórios. Para cada plaintext, a saída base da {} é calculada e depois cada uma das 128 posições do plaintext é invertida individualmente.</p>
<p>O relatório não lista cada plaintext. Ele agrupa os resultados em quadros estatísticos para manter o arquivo pequeno mesmo quando o teste usa milhões de plaintexts.</p>
<p>A convenção de posição é <code>0 = bit mais significativo do bloco de 128 bits</code>.</p>
<nav class="nav">
<a href="#metadados">Metadados</a>
<a href="#sumario">Sumário global</a>
<a href="#entrada">Por bit de entrada</a>
<a href="#saida">Por bit de saída</a>
<a href="#histograma">Histograma</a>
</nav>
"##
        ,
        title,
        title,
        phase_label
    )
    .expect("parametric report header must be written");

    writeln!(
        writer,
        r#"<section id="metadados" class="panel">
<h2>Metadados</h2>
<p>Esta tabela registra os parâmetros usados nesta execução. Chave, nonce e plaintexts são sorteados novamente a cada execução.</p>
<div class="table-wrap compact">
<table class="metadata">
<thead><tr><th>Campo</th><th>Valor</th></tr></thead>
<tbody>
<tr><th>Escopo</th><td>{}</td></tr>
<tr><th>Rodadas IDEA por instância</th><td><code>{}</code></td></tr>
<tr><th>Plaintexts aleatórios</th><td>{}</td></tr>
<tr><th>Threads</th><td>{}</td></tr>
<tr><th>Inversões por plaintext</th><td>{}</td></tr>
<tr><th>Total de inversões</th><td>{}</td></tr>
<tr><th>Chave aleatória de usuário</th><td><code>{}</code></td></tr>
<tr><th>Nonce aleatório da mensagem</th><td><code>{}</code></td></tr>
<tr><th>Primeiro plaintext amostrado</th><td><code>{}</code></td></tr>
<tr><th>{}</th><td><code>{}</code></td></tr>
</tbody>
</table>
</div>
</section>
"#,
        scope_description,
        format_idea_round_limit(idea_rounds),
        plaintexts,
        threads,
        BLOCK_BITS,
        summary.cases,
        format_hex(user_key),
        format_hex(message_nonce),
        format_hex(&first_plaintext),
        first_output_label,
        format_hex(&first_phase1)
    )
    .expect("parametric metadata must be written");

    writeln!(
        writer,
        r#"<section id="sumario" class="panel">
<h2>Sumário global</h2>
<p>Este quadro agrega todas as inversões de todos os plaintexts. Em uma difusão equilibrada de bloco de 128 bits, a média esperada fica próxima de 64 bits alterados.</p>
<div class="table-wrap compact">
<table class="metadata">
<thead><tr><th>Métrica</th><th>Valor</th></tr></thead>
<tbody>
<tr><th>Casos</th><td>{}</td></tr>
<tr><th>Mínimo de bits alterados</th><td>{}</td></tr>
<tr><th>Máximo de bits alterados</th><td>{}</td></tr>
<tr><th>Média de bits alterados</th><td>{:.4}</td></tr>
<tr><th>Desvio padrão</th><td>{:.4}</td></tr>
<tr><th>Menor média por plaintext</th><td>{:.4}</td></tr>
<tr><th>Maior média por plaintext</th><td>{:.4}</td></tr>
<tr><th>Média das médias por plaintext</th><td>{:.4}</td></tr>"#,
        summary.cases,
        summary.min_changed_bits,
        summary.max_changed_bits,
        summary.average_changed_bits(),
        summary.standard_deviation(),
        summary.min_plaintext_average,
        summary.max_plaintext_average,
        summary.average_plaintext_average()
    )
    .expect("parametric summary must be written");

    for radius in AVALANCHE_CENTRAL_RANGE_RADII {
        let start = AVALANCHE_EXPECTED_CHANGED_BITS - radius;
        let end = AVALANCHE_EXPECTED_CHANGED_BITS + radius;

        writeln!(
            writer,
            "<tr><th>Faixa central {start}..={end}</th><td>{} casos ({:.4}%)</td></tr>",
            summary.central_range_cases(radius),
            summary.central_range_percent(radius)
        )
        .expect("parametric central range must be written");
    }

    writeln!(
        writer,
        r#"</tbody>
</table>
</div>
</section>

<section id="entrada" class="panel">
<h2>Resumo por bit de entrada invertido</h2>
<p>Cada linha agrupa todos os plaintexts para uma posição de entrada específica. Assim, a linha da posição <code>0</code> resume o que aconteceu quando o bit 0 foi invertido em todos os plaintexts testados.</p>
<div class="toolbar">
<input type="search" data-filter-table="input-table" placeholder="Filtrar por posição ou valor">
<span class="hint">A tabela tem 128 linhas e cabeçalho fixo.</span>
</div>
<div class="table-wrap">
<table id="input-table">
<thead>
<tr><th>Bit de entrada invertido</th><th>Casos</th><th>Mínimo</th><th>Máximo</th><th>Média</th><th>Desvio padrão</th><th>64 ± 16</th><th>64 ± 12</th><th>64 ± 8</th><th>64 ± 4</th></tr>
</thead>
<tbody>"#
    )
    .expect("parametric input table must be opened");

    for (input_position, input_summary) in input_summaries.iter().enumerate() {
        writeln!(
            writer,
            "<tr><td>{input_position}</td><td>{}</td><td>{}</td><td>{}</td><td>{:.4}</td><td>{:.4}</td><td>{:.4}%</td><td>{:.4}%</td><td>{:.4}%</td><td>{:.4}%</td></tr>",
            input_summary.cases,
            input_summary.min_changed_bits,
            input_summary.max_changed_bits,
            input_summary.average_changed_bits(),
            input_summary.standard_deviation(),
            input_summary.central_range_percent(16),
            input_summary.central_range_percent(12),
            input_summary.central_range_percent(8),
            input_summary.central_range_percent(4)
        )
        .expect("parametric input row must be written");
    }

    writeln!(
        writer,
        r#"</tbody>
</table>
</div>
</section>

<section id="saida" class="panel">
<h2>Frequência por bit de saída</h2>
<p>Esta seção conta quantas vezes cada posição de saída mudou em todas as inversões. O percentual é calculado sobre o total de inversões. O resumo destaca rapidamente a menor e a maior frequência observadas.</p>
<div class="table-wrap compact">
<table class="metadata">
<thead><tr><th>Métrica</th><th>Valor</th></tr></thead>
<tbody>
<tr><th>Casos por posição</th><td>{}</td></tr>
<tr><th>Menor contagem</th><td>posição {} com {} alterações</td></tr>
<tr><th>Menor percentual</th><td>{:.4}%</td></tr>
<tr><th>Maior contagem</th><td>posição {} com {} alterações</td></tr>
<tr><th>Maior percentual</th><td>{:.4}%</td></tr>
<tr><th>Contagem média</th><td>{:.4}</td></tr>
</tbody>
</table>
</div>
<div class="toolbar">
<input type="search" data-filter-table="output-table" placeholder="Filtrar por posição, contagem ou percentual">
<span class="hint">A tabela tem 128 linhas.</span>
</div>
<div class="table-wrap compact">
<table id="output-table">
<thead>
<tr><th>Bit de saída</th><th>Contagem</th><th>Percentual</th></tr>
</thead>
<tbody>"#,
        summary.cases,
        output_position_summary.min_position,
        output_position_summary.min_count,
        output_position_summary.min_percent,
        output_position_summary.max_position,
        output_position_summary.max_count,
        output_position_summary.max_percent,
        output_position_summary.average_count
    )
    .expect("parametric output section must be opened");

    for (output_position, count) in output_position_counts.iter().enumerate() {
        let percent = *count as f64 * 100.0 / summary.cases as f64;

        writeln!(
            writer,
            "<tr><td>{output_position}</td><td>{count}</td><td>{percent:.4}</td></tr>"
        )
        .expect("parametric output row must be written");
    }

    writeln!(
        writer,
        r#"</tbody>
</table>
</div>
</section>

<section id="histograma" class="panel">
<h2>Histograma de bits alterados</h2>
<p>O histograma mostra quantos casos produziram cada peso de Hamming na diferença entre a saída base e a saída após inverter um bit de entrada.</p>
<div class="table-wrap compact">
<table>
<thead><tr><th>Bits alterados</th><th>Casos</th><th>Percentual</th></tr></thead>
<tbody>"#
    )
    .expect("parametric histogram must be opened");

    for (changed_bits, count) in summary.histogram.iter().enumerate() {
        if *count > 0 {
            let percent = *count as f64 * 100.0 / summary.cases as f64;

            writeln!(
                writer,
                "<tr><td>{changed_bits}</td><td>{count}</td><td>{percent:.4}</td></tr>"
            )
            .expect("parametric histogram row must be written");
        }
    }

    writeln!(
        writer,
        r#"</tbody>
</table>
</div>
</section>

<script>
document.querySelectorAll("input[data-filter-table]").forEach((input) => {{
    const table = document.getElementById(input.dataset.filterTable);
    const rows = Array.from(table.querySelectorAll("tbody tr"));
    input.addEventListener("input", () => {{
        const query = input.value.trim().toLowerCase();
        for (const row of rows) {{
            row.hidden = query.length > 0 && !row.textContent.toLowerCase().includes(query);
        }}
    }});
}});
</script>
</main>
</body>
</html>"#
    )
    .expect("parametric report footer must be written");
}

fn write_parallel_avalanche_summary_report(
    path: &str,
    title: &str,
    scope_label: &str,
    scope_description: &str,
    first_output_label: &str,
    plaintexts: usize,
    threads: usize,
    repetitions: usize,
    run_index: usize,
    round_control: Phase1IdeaRoundControl,
    labels: AvalancheReportLabels<'_>,
    user_key: &[u8; BLOCK_BYTES],
    message_nonce: &[u8; IDEA128_MESSAGE_NONCE_BYTES],
    first_plaintext: [u8; BLOCK_BYTES],
    first_output: [u8; BLOCK_BYTES],
    summary: &AvalancheSummary,
) {
    create_dir_all("target/cryptanalysis").expect("cryptanalysis report directory must be created");

    let file = File::create(path).expect("parallel avalanche summary report file must be created");
    let mut writer = BufWriter::new(file);
    let enabled_instances = round_control
        .instances
        .iter()
        .filter(|control| !control.is_disabled())
        .count();
    let disabled_instances = PHASE1_IDEA_INSTANCES - enabled_instances;

    writeln!(
        writer,
        r##"<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
:root {{
    color-scheme: light;
    --bg: #f6f7f9;
    --panel: #ffffff;
    --text: #18202a;
    --muted: #5c6673;
    --line: #d9dee7;
    --head: #edf1f7;
    --accent: #1d6fd8;
    --code: #f0f3f8;
}}
* {{ box-sizing: border-box; }}
body {{
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    line-height: 1.45;
}}
main {{
    width: min(1320px, calc(100vw - 32px));
    margin: 0 auto;
    padding: 24px 0 48px;
}}
.topbar {{
    display: flex;
    justify-content: space-between;
    gap: 16px;
    align-items: flex-start;
    margin-bottom: 18px;
}}
h1, h2 {{ margin: 0 0 12px; line-height: 1.2; }}
h1 {{ font-size: 28px; max-width: 880px; }}
h2 {{ font-size: 20px; margin-top: 28px; }}
p {{ margin: 0 0 14px; color: var(--muted); }}
code {{
    background: var(--code);
    border: 1px solid var(--line);
    border-radius: 4px;
    padding: 1px 5px;
    font-family: ui-monospace, SFMono-Regular, Consolas, "Liberation Mono", monospace;
    font-size: 0.94em;
}}
.language {{
    display: flex;
    gap: 8px;
    align-items: center;
    color: var(--muted);
    font-size: 14px;
    white-space: nowrap;
}}
select {{
    border: 1px solid var(--line);
    border-radius: 6px;
    background: var(--panel);
    color: var(--text);
    padding: 7px 10px;
    font: inherit;
}}
.panel {{
    background: var(--panel);
    border: 1px solid var(--line);
    border-radius: 8px;
    padding: 16px;
    margin-top: 16px;
    box-shadow: 0 1px 2px rgb(0 0 0 / 0.04);
}}
.metric-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: 10px;
}}
.metric {{
    border: 1px solid var(--line);
    border-radius: 8px;
    padding: 12px;
    background: #fbfcfe;
}}
.metric .label {{
    color: var(--muted);
    font-size: 13px;
    margin-bottom: 4px;
}}
.metric .value {{
    font-size: 22px;
    font-weight: 700;
}}
.table-wrap {{
    border: 1px solid var(--line);
    border-radius: 8px;
    overflow: auto;
    max-height: 520px;
    background: var(--panel);
}}
table {{
    border-collapse: separate;
    border-spacing: 0;
    width: max-content;
    min-width: 100%;
    font-size: 13px;
}}
th, td {{
    border-right: 1px solid var(--line);
    border-bottom: 1px solid var(--line);
    padding: 7px 9px;
    text-align: right;
    white-space: nowrap;
}}
th {{
    position: sticky;
    top: 0;
    z-index: 2;
    background: var(--head);
    color: #243044;
    font-weight: 650;
}}
.metadata th {{ text-align: left; width: 280px; }}
.metadata td {{ text-align: left; white-space: normal; }}
tbody tr:nth-child(even) td {{ background: #fafbfc; }}
tbody tr:hover td {{ background: #eef6ff; }}
.toolbar {{
    display: flex;
    gap: 10px;
    align-items: center;
    margin: 10px 0;
    flex-wrap: wrap;
}}
.toolbar input {{
    width: min(420px, 100%);
    border: 1px solid var(--line);
    border-radius: 6px;
    padding: 8px 10px;
    font: inherit;
}}
.hint {{ font-size: 13px; color: var(--muted); }}
.nav {{
    display: flex;
    gap: 8px;
    flex-wrap: wrap;
    margin-top: 14px;
}}
.nav a {{
    color: var(--accent);
    text-decoration: none;
    border: 1px solid var(--line);
    background: var(--panel);
    border-radius: 6px;
    padding: 6px 9px;
}}
.nav a:hover {{ border-color: var(--accent); }}
@media (max-width: 720px) {{
    .topbar {{ display: block; }}
    .language {{ margin-top: 12px; }}
    h1 {{ font-size: 24px; }}
}}
</style>
</head>
<body>
<main>
<div class="topbar">
<div>
<h1 data-i18n="title">{}</h1>
<p data-i18n="intro">{}</p>
<p data-i18n="positionConvention">A convenção de posição é 0 = bit mais significativo do bloco de 128 bits.</p>
<nav class="nav">
<a href="#metadados" data-i18n="navMetadata">Metadados</a>
<a href="#controle" data-i18n="navControl">Controle IDEA</a>
<a href="#sumario" data-i18n="navSummary">Sumário</a>
<a href="#faixas" data-i18n="navRanges">Faixas centrais</a>
<a href="#histograma" data-i18n="navHistogram">Histograma</a>
</nav>
</div>
<label class="language">
<span data-i18n="languageLabel">Idioma</span>
<select id="language-select" aria-label="Language">
<option value="pt-BR">Português do Brasil</option>
<option value="en">English</option>
</select>
</label>
</div>

<section id="metadados" class="panel">
<h2 data-i18n="metadataTitle">Metadados</h2>
<p data-i18n="metadataText">Os valores abaixo identificam a execução. Chave, nonce e plaintexts são sorteados novamente a cada execução do teste.</p>
<div class="table-wrap">
<table class="metadata">
<thead><tr><th data-i18n="field">Campo</th><th data-i18n="value">Valor</th></tr></thead>
<tbody>
<tr><th data-i18n="scope">Escopo</th><td>{scope_description}</td></tr>
<tr><th data-i18n="transform">Transformação</th><td>{scope_label}</td></tr>
<tr><th data-i18n="run">Execução</th><td>{run_index:03}/{repetitions:03}</td></tr>
<tr><th data-i18n="repetitions">Repetições configuradas</th><td>{repetitions}</td></tr>
<tr><th data-i18n="repetitionsEnv">Variável de repetições</th><td><code>{}</code></td></tr>
<tr><th data-i18n="threads">Threads</th><td>{threads}</td></tr>
<tr><th data-i18n="threadsEnv">Variável de threads</th><td><code>{}</code></td></tr>
<tr><th data-i18n="plaintexts">Plaintexts aleatórios</th><td>{plaintexts}</td></tr>
<tr><th data-i18n="plaintextsEnv">Variável de plaintexts</th><td><code>{}</code></td></tr>
<tr><th data-i18n="flipsPerPlaintext">Inversões por plaintext</th><td>{BLOCK_BITS}</td></tr>
<tr><th data-i18n="totalFlips">Total de inversões</th><td>{}</td></tr>
<tr><th data-i18n="roundControl">Vetor de controle das rodadas</th><td><code>{}</code></td></tr>
<tr><th data-i18n="roundControlEnv">Variável do vetor de controle</th><td><code>{}</code></td></tr>
<tr><th data-i18n="enabledInstances">Instâncias IDEA ativas</th><td>{enabled_instances}</td></tr>
<tr><th data-i18n="disabledInstances">Instâncias IDEA eliminadas</th><td>{disabled_instances}</td></tr>
<tr><th data-i18n="userKey">Chave aleatória de usuário</th><td><code>{}</code></td></tr>
<tr><th data-i18n="nonce">Nonce aleatório da mensagem</th><td><code>{}</code></td></tr>
<tr><th data-i18n="firstPlaintext">Primeiro plaintext amostrado</th><td><code>{}</code></td></tr>
<tr><th>{first_output_label}</th><td><code>{}</code></td></tr>
</tbody>
</table>
</div>
</section>

<section id="controle" class="panel">
<h2 data-i18n="controlTitle">{}</h2>
<p data-i18n="controlText">{}</p>
<div class="table-wrap">
<table>
<thead>
<tr>
<th data-i18n="instance">Instância</th>
<th data-i18n="pair">Par processado</th>
<th data-i18n="controlValue">Valor</th>
<th data-i18n="completeRounds">Rodadas completas</th>
<th data-i18n="finalTransform">Transformação final</th>
<th data-i18n="status">Status</th>
</tr>
</thead>
<tbody>"##,
        labels.single_title_pt,
        labels.single_intro_pt,
        labels.repetitions_env,
        labels.threads_env,
        labels.plaintexts_env,
        summary.cases,
        round_control.format_vector(),
        labels.round_control_env,
        format_hex(user_key),
        format_hex(message_nonce),
        format_hex(&first_plaintext),
        format_hex(&first_output),
        labels.control_title_pt,
        labels.control_text_pt
    )
    .expect("parallel avalanche report header must be written");

    for (instance_index, control) in round_control.instances.iter().enumerate() {
        let pair_label = (labels.instance_label)(instance_index);
        let final_transform_key = if control.applies_final_transform() {
            "yes"
        } else {
            "no"
        };
        let final_transform_label = if control.applies_final_transform() {
            "Sim"
        } else {
            "Não"
        };
        let status_key = if control.is_disabled() {
            "disabled"
        } else {
            "enabled"
        };
        let status_label = if control.is_disabled() {
            "Eliminada"
        } else {
            "Ativa"
        };

        writeln!(
            writer,
            r#"<tr><td>{instance_index}</td><td>{pair_label}</td><td><code>{}</code></td><td>{}</td><td data-i18n="{final_transform_key}">{final_transform_label}</td><td data-i18n="{status_key}">{status_label}</td></tr>"#,
            control.format_value(),
            control.complete_rounds()
        )
        .expect("parallel avalanche IDEA-control row must be written");
    }

    writeln!(
        writer,
        r#"</tbody>
</table>
</div>
</section>

<section id="sumario" class="panel">
<h2 data-i18n="summaryTitle">Sumário global</h2>
<p data-i18n="summaryText">Este quadro agrega todas as inversões. Em uma difusão equilibrada de bloco de 128 bits, a média esperada fica próxima de 64 bits alterados.</p>
<div class="metric-grid">
<div class="metric"><div class="label" data-i18n="cases">Casos</div><div class="value">{}</div></div>
<div class="metric"><div class="label" data-i18n="minChanged">Mínimo alterado</div><div class="value">{}</div></div>
<div class="metric"><div class="label" data-i18n="maxChanged">Máximo alterado</div><div class="value">{}</div></div>
<div class="metric"><div class="label" data-i18n="avgChanged">Média alterada</div><div class="value">{:.4}</div></div>
<div class="metric"><div class="label" data-i18n="stddev">Desvio padrão</div><div class="value">{:.4}</div></div>
<div class="metric"><div class="label" data-i18n="avgPlaintextAvg">Média das médias por plaintext</div><div class="value">{:.4}</div></div>
</div>
<div class="table-wrap" style="margin-top: 12px;">
<table class="metadata">
<tbody>
<tr><th data-i18n="minPlaintextAvg">Menor média por plaintext</th><td>{:.4}</td></tr>
<tr><th data-i18n="maxPlaintextAvg">Maior média por plaintext</th><td>{:.4}</td></tr>
</tbody>
</table>
</div>
</section>

<section id="faixas" class="panel">
<h2 data-i18n="rangesTitle">Faixas centrais</h2>
<p data-i18n="rangesText">As faixas mostram a concentração dos resultados ao redor de 64 bits alterados, o centro esperado para um bloco de 128 bits.</p>
<div class="table-wrap">
<table>
<thead><tr><th data-i18n="range">Faixa</th><th data-i18n="rangeCases">Casos</th><th data-i18n="percent">Percentual</th></tr></thead>
<tbody>"#,
        summary.cases,
        summary.min_changed_bits,
        summary.max_changed_bits,
        summary.average_changed_bits(),
        summary.standard_deviation(),
        summary.average_plaintext_average(),
        summary.min_plaintext_average,
        summary.max_plaintext_average
    )
    .expect("parallel avalanche report header must be written");

    for radius in AVALANCHE_CENTRAL_RANGE_RADII {
        let start = AVALANCHE_EXPECTED_CHANGED_BITS - radius;
        let end = AVALANCHE_EXPECTED_CHANGED_BITS + radius;

        writeln!(
            writer,
            "<tr><td>{start}..={end}</td><td>{}</td><td>{:.4}</td></tr>",
            summary.central_range_cases(radius),
            summary.central_range_percent(radius)
        )
        .expect("parallel avalanche central range row must be written");
    }

    writeln!(
        writer,
        r#"</tbody>
</table>
</div>
</section>

<section id="histograma" class="panel">
<h2 data-i18n="histogramTitle">Histograma de bits alterados</h2>
<p data-i18n="histogramText">O histograma mostra quantas inversões produziram cada peso de Hamming na diferença entre a saída base e a saída após inverter um bit de entrada.</p>
<div class="toolbar">
<input type="search" data-filter-table="histogram-table" data-i18n-placeholder="filterHistogram" placeholder="Filtrar por bits alterados, casos ou percentual">
<span class="hint" data-i18n="filterHint">A busca filtra as linhas visíveis da tabela.</span>
</div>
<div class="table-wrap">
<table id="histogram-table">
<thead><tr><th data-i18n="changedBits">Bits alterados</th><th data-i18n="cases">Casos</th><th data-i18n="percent">Percentual</th></tr></thead>
<tbody>"#
    )
    .expect("parallel avalanche histogram section must be written");

    for (changed_bits, count) in summary.histogram.iter().enumerate() {
        if *count > 0 {
            let percent = *count as f64 * 100.0 / summary.cases as f64;

            writeln!(
                writer,
                "<tr><td>{changed_bits}</td><td>{count}</td><td>{percent:.4}</td></tr>"
            )
            .expect("parallel avalanche histogram row must be written");
        }
    }

    writeln!(
        writer,
        r#"</tbody>
</table>
</div>
</section>

<script>
const translations = {{
    "pt-BR": {{
        title: "{}",
        intro: "{}",
        positionConvention: "A convenção de posição é 0 = bit mais significativo do bloco de 128 bits.",
        navMetadata: "Metadados",
        navControl: "Controle IDEA",
        navSummary: "Sumário",
        navRanges: "Faixas centrais",
        navHistogram: "Histograma",
        languageLabel: "Idioma",
        metadataTitle: "Metadados",
        metadataText: "Os valores abaixo identificam a execução. Chave, nonce e plaintexts são sorteados novamente a cada execução do teste.",
        field: "Campo",
        value: "Valor",
        scope: "Escopo",
        transform: "Transformação",
        run: "Execução",
        repetitions: "Repetições configuradas",
        repetitionsEnv: "Variável de repetições",
        threads: "Threads",
        threadsEnv: "Variável de threads",
        plaintexts: "Plaintexts aleatórios",
        plaintextsEnv: "Variável de plaintexts",
        flipsPerPlaintext: "Inversões por plaintext",
        totalFlips: "Total de inversões",
        roundControl: "Vetor de controle das rodadas",
        roundControlEnv: "Variável do vetor de controle",
        enabledInstances: "Instâncias IDEA ativas",
        disabledInstances: "Instâncias IDEA eliminadas",
        userKey: "Chave aleatória de usuário",
        nonce: "Nonce aleatório da mensagem",
        firstPlaintext: "Primeiro plaintext amostrado",
        controlTitle: "{}",
        controlText: "{}",
        instance: "Instância",
        pair: "Par processado",
        controlValue: "Valor",
        completeRounds: "Rodadas completas",
        finalTransform: "Transformação final",
        status: "Status",
        yes: "Sim",
        no: "Não",
        enabled: "Ativa",
        disabled: "Eliminada",
        summaryTitle: "Sumário global",
        summaryText: "Este quadro agrega todas as inversões. Em uma difusão equilibrada de bloco de 128 bits, a média esperada fica próxima de 64 bits alterados.",
        cases: "Casos",
        minChanged: "Mínimo alterado",
        maxChanged: "Máximo alterado",
        avgChanged: "Média alterada",
        stddev: "Desvio padrão",
        avgPlaintextAvg: "Média das médias por plaintext",
        minPlaintextAvg: "Menor média por plaintext",
        maxPlaintextAvg: "Maior média por plaintext",
        rangesTitle: "Faixas centrais",
        rangesText: "As faixas mostram a concentração dos resultados ao redor de 64 bits alterados, o centro esperado para um bloco de 128 bits.",
        range: "Faixa",
        rangeCases: "Casos",
        percent: "Percentual",
        histogramTitle: "Histograma de bits alterados",
        histogramText: "O histograma mostra quantas inversões produziram cada peso de Hamming na diferença entre a saída base e a saída após inverter um bit de entrada.",
        changedBits: "Bits alterados",
        filterHistogram: "Filtrar por bits alterados, casos ou percentual",
        filterHint: "A busca filtra as linhas visíveis da tabela."
    }},
    en: {{
        title: "{}",
        intro: "{}",
        positionConvention: "Position convention is 0 = most significant bit of the 128-bit block.",
        navMetadata: "Metadata",
        navControl: "IDEA control",
        navSummary: "Summary",
        navRanges: "Central ranges",
        navHistogram: "Histogram",
        languageLabel: "Language",
        metadataTitle: "Metadata",
        metadataText: "The values below identify this run. The key, nonce, and plaintexts are generated again on every test run.",
        field: "Field",
        value: "Value",
        scope: "Scope",
        transform: "Transform",
        run: "Run",
        repetitions: "Configured repetitions",
        repetitionsEnv: "Repetitions variable",
        threads: "Threads",
        threadsEnv: "Threads variable",
        plaintexts: "Random plaintexts",
        plaintextsEnv: "Plaintexts variable",
        flipsPerPlaintext: "Flips per plaintext",
        totalFlips: "Total flips",
        roundControl: "Round-control vector",
        roundControlEnv: "Round-control variable",
        enabledInstances: "Active IDEA instances",
        disabledInstances: "Eliminated IDEA instances",
        userKey: "Random user key",
        nonce: "Random message nonce",
        firstPlaintext: "First sampled plaintext",
        controlTitle: "{}",
        controlText: "{}",
        instance: "Instance",
        pair: "Processed pair",
        controlValue: "Value",
        completeRounds: "Complete rounds",
        finalTransform: "Final transform",
        status: "Status",
        yes: "Yes",
        no: "No",
        enabled: "Active",
        disabled: "Eliminated",
        summaryTitle: "Global summary",
        summaryText: "This panel aggregates all flips. For balanced diffusion over a 128-bit block, the expected average is close to 64 changed bits.",
        cases: "Cases",
        minChanged: "Minimum changed",
        maxChanged: "Maximum changed",
        avgChanged: "Average changed",
        stddev: "Standard deviation",
        avgPlaintextAvg: "Average of per-plaintext averages",
        minPlaintextAvg: "Lowest per-plaintext average",
        maxPlaintextAvg: "Highest per-plaintext average",
        rangesTitle: "Central ranges",
        rangesText: "These ranges show how concentrated the results are around 64 changed bits, the expected center for a 128-bit block.",
        range: "Range",
        rangeCases: "Cases",
        percent: "Percent",
        histogramTitle: "Changed-bit histogram",
        histogramText: "The histogram shows how many flips produced each Hamming weight in the difference between the baseline output and the output after one input bit was flipped.",
        changedBits: "Changed bits",
        filterHistogram: "Filter by changed bits, cases, or percent",
        filterHint: "Search filters the visible table rows."
    }}
}};

function applyLanguage(language) {{
    const selected = translations[language] ? language : "pt-BR";
    document.documentElement.lang = selected;
    document.querySelectorAll("[data-i18n]").forEach((element) => {{
        const key = element.dataset.i18n;
        element.textContent = translations[selected][key] || element.textContent;
    }});
    document.querySelectorAll("[data-i18n-placeholder]").forEach((element) => {{
        const key = element.dataset.i18nPlaceholder;
        element.placeholder = translations[selected][key] || element.placeholder;
    }});
    localStorage.setItem("idea128-avalanche-summary-language", selected);
}}

const languageSelect = document.getElementById("language-select");
const savedLanguage = localStorage.getItem("idea128-avalanche-summary-language") || "pt-BR";
languageSelect.value = savedLanguage;
applyLanguage(savedLanguage);
languageSelect.addEventListener("change", () => applyLanguage(languageSelect.value));

document.querySelectorAll("input[data-filter-table]").forEach((input) => {{
    const table = document.getElementById(input.dataset.filterTable);
    const rows = Array.from(table.querySelectorAll("tbody tr"));
    input.addEventListener("input", () => {{
        const query = input.value.trim().toLowerCase();
        for (const row of rows) {{
            row.hidden = query.length > 0 && !row.textContent.toLowerCase().includes(query);
        }}
    }});
}});
</script>
</main>
</body>
</html>"#
    ,
        labels.single_title_pt,
        labels.single_intro_pt,
        labels.control_title_pt,
        labels.control_text_pt,
        labels.single_title_en,
        labels.single_intro_en,
        labels.control_title_en,
        labels.control_text_en
    )
    .expect("parallel avalanche report footer must be written");
}

fn write_avalanche_average_report(
    path: &str,
    title: &str,
    scope_label: &str,
    scope_description: &str,
    plaintexts: usize,
    threads: usize,
    repetitions: usize,
    round_control: Phase1IdeaRoundControl,
    results: &[AvalancheRunResult],
    combined_summary: &AvalancheSummary,
    labels: AvalancheReportLabels<'_>,
) {
    assert_eq!(results.len(), repetitions);
    create_dir_all("target/cryptanalysis").expect("cryptanalysis report directory must be created");

    let file = File::create(path).expect("avalanche average report file must be created");
    let mut writer = BufWriter::new(file);
    let enabled_instances = round_control
        .instances
        .iter()
        .filter(|control| !control.is_disabled())
        .count();
    let disabled_instances = PHASE1_IDEA_INSTANCES - enabled_instances;
    let repetitions_as_f64 = repetitions as f64;
    let mean_run_average = results
        .iter()
        .map(|result| result.summary.average_changed_bits())
        .sum::<f64>()
        / repetitions_as_f64;
    let mean_run_stddev = results
        .iter()
        .map(|result| result.summary.standard_deviation())
        .sum::<f64>()
        / repetitions_as_f64;
    let min_run_average = results
        .iter()
        .map(|result| result.summary.average_changed_bits())
        .fold(f64::INFINITY, f64::min);
    let max_run_average = results
        .iter()
        .map(|result| result.summary.average_changed_bits())
        .fold(f64::NEG_INFINITY, f64::max);
    let total_plaintexts = plaintexts * repetitions;

    writeln!(
        writer,
        r##"<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} - average</title>
<style>
:root {{
    color-scheme: light;
    --bg: #f6f7f9;
    --panel: #ffffff;
    --text: #18202a;
    --muted: #5c6673;
    --line: #d9dee7;
    --head: #edf1f7;
    --accent: #1d6fd8;
    --code: #f0f3f8;
}}
* {{ box-sizing: border-box; }}
body {{
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    line-height: 1.45;
}}
main {{
    width: min(1480px, calc(100vw - 32px));
    margin: 0 auto;
    padding: 24px 0 48px;
}}
.topbar {{
    display: flex;
    justify-content: space-between;
    gap: 16px;
    align-items: flex-start;
    margin-bottom: 18px;
}}
h1, h2 {{ margin: 0 0 12px; line-height: 1.2; }}
h1 {{ font-size: 28px; max-width: 900px; }}
h2 {{ font-size: 20px; margin-top: 28px; }}
p {{ margin: 0 0 14px; color: var(--muted); }}
code {{
    background: var(--code);
    border: 1px solid var(--line);
    border-radius: 4px;
    padding: 1px 5px;
    font-family: ui-monospace, SFMono-Regular, Consolas, "Liberation Mono", monospace;
    font-size: 0.94em;
}}
.language {{
    display: flex;
    gap: 8px;
    align-items: center;
    color: var(--muted);
    font-size: 14px;
    white-space: nowrap;
}}
select {{
    border: 1px solid var(--line);
    border-radius: 6px;
    background: var(--panel);
    color: var(--text);
    padding: 7px 10px;
    font: inherit;
}}
.panel {{
    background: var(--panel);
    border: 1px solid var(--line);
    border-radius: 8px;
    padding: 16px;
    margin-top: 16px;
    box-shadow: 0 1px 2px rgb(0 0 0 / 0.04);
}}
.metric-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
    gap: 10px;
}}
.metric {{
    border: 1px solid var(--line);
    border-radius: 8px;
    padding: 12px;
    background: #fbfcfe;
}}
.metric .label {{
    color: var(--muted);
    font-size: 13px;
    margin-bottom: 4px;
}}
.metric .value {{
    font-size: 22px;
    font-weight: 700;
}}
.table-wrap {{
    border: 1px solid var(--line);
    border-radius: 8px;
    overflow: auto;
    max-height: 560px;
    background: var(--panel);
}}
table {{
    border-collapse: separate;
    border-spacing: 0;
    width: max-content;
    min-width: 100%;
    font-size: 13px;
}}
th, td {{
    border-right: 1px solid var(--line);
    border-bottom: 1px solid var(--line);
    padding: 7px 9px;
    text-align: right;
    white-space: nowrap;
}}
th {{
    position: sticky;
    top: 0;
    z-index: 2;
    background: var(--head);
    color: #243044;
    font-weight: 650;
}}
td.text, th.text {{ text-align: left; }}
.metadata th {{ text-align: left; width: 280px; }}
.metadata td {{ text-align: left; white-space: normal; }}
tbody tr:nth-child(even) td {{ background: #fafbfc; }}
tbody tr:hover td {{ background: #eef6ff; }}
.toolbar {{
    display: flex;
    gap: 10px;
    align-items: center;
    margin: 10px 0;
    flex-wrap: wrap;
}}
.toolbar input {{
    width: min(420px, 100%);
    border: 1px solid var(--line);
    border-radius: 6px;
    padding: 8px 10px;
    font: inherit;
}}
.hint {{ font-size: 13px; color: var(--muted); }}
.nav {{
    display: flex;
    gap: 8px;
    flex-wrap: wrap;
    margin-top: 14px;
}}
.nav a {{
    color: var(--accent);
    text-decoration: none;
    border: 1px solid var(--line);
    background: var(--panel);
    border-radius: 6px;
    padding: 6px 9px;
}}
.nav a:hover {{ border-color: var(--accent); }}
@media (max-width: 720px) {{
    .topbar {{ display: block; }}
    .language {{ margin-top: 12px; }}
    h1 {{ font-size: 24px; }}
}}
</style>
</head>
<body>
<main>
<div class="topbar">
<div>
<h1 data-i18n="title">{}</h1>
<p data-i18n="intro">{}</p>
<p data-i18n="positionConvention">A convenção de posição é 0 = bit mais significativo do bloco de 128 bits.</p>
<nav class="nav">
<a href="#metadados" data-i18n="navMetadata">Metadados</a>
<a href="#controle" data-i18n="navControl">Controle IDEA</a>
<a href="#media" data-i18n="navAverage">Médias</a>
<a href="#execucoes" data-i18n="navRuns">Execuções</a>
<a href="#faixas" data-i18n="navRanges">Faixas centrais</a>
<a href="#histograma" data-i18n="navHistogram">Histograma</a>
</nav>
</div>
<label class="language">
<span data-i18n="languageLabel">Idioma</span>
<select id="language-select" aria-label="Language">
<option value="pt-BR">Português do Brasil</option>
<option value="en">English</option>
</select>
</label>
</div>

<section id="metadados" class="panel">
<h2 data-i18n="metadataTitle">Metadados</h2>
<p data-i18n="metadataText">Os valores abaixo identificam a série de execuções agregadas neste arquivo.</p>
<div class="table-wrap">
<table class="metadata">
<thead><tr><th data-i18n="field">Campo</th><th data-i18n="value">Valor</th></tr></thead>
<tbody>
<tr><th data-i18n="scope">Escopo</th><td>{scope_description}</td></tr>
<tr><th data-i18n="transform">Transformação</th><td>{scope_label}</td></tr>
<tr><th data-i18n="repetitions">Repetições</th><td>{repetitions}</td></tr>
<tr><th data-i18n="repetitionsEnv">Variável de repetições</th><td><code>{}</code></td></tr>
<tr><th data-i18n="threads">Threads por execução</th><td>{threads}</td></tr>
<tr><th data-i18n="plaintexts">Plaintexts por execução</th><td>{plaintexts}</td></tr>
<tr><th data-i18n="totalPlaintexts">Plaintexts totais</th><td>{total_plaintexts}</td></tr>
<tr><th data-i18n="flipsPerPlaintext">Inversões por plaintext</th><td>{BLOCK_BITS}</td></tr>
<tr><th data-i18n="totalFlips">Total de inversões</th><td>{}</td></tr>
<tr><th data-i18n="roundControl">Vetor de controle das rodadas</th><td><code>{}</code></td></tr>
<tr><th data-i18n="enabledInstances">Instâncias IDEA ativas</th><td>{enabled_instances}</td></tr>
<tr><th data-i18n="disabledInstances">Instâncias IDEA eliminadas</th><td>{disabled_instances}</td></tr>
</tbody>
</table>
</div>
</section>

<section id="controle" class="panel">
<h2 data-i18n="controlTitle">{}</h2>
<p data-i18n="controlText">{}</p>
<div class="table-wrap">
<table>
<thead>
<tr>
<th data-i18n="instance">Instância</th>
<th data-i18n="pair">Par processado</th>
<th data-i18n="controlValue">Valor</th>
<th data-i18n="completeRounds">Rodadas completas</th>
<th data-i18n="finalTransform">Transformação final</th>
<th data-i18n="status">Status</th>
</tr>
</thead>
<tbody>"##,
        labels.average_title_pt,
        labels.average_intro_pt,
        labels.repetitions_env,
        combined_summary.cases,
        round_control.format_vector(),
        labels.control_title_pt,
        labels.average_control_text_pt
    )
    .expect("avalanche average report header must be written");

    for (instance_index, control) in round_control.instances.iter().enumerate() {
        let pair_label = (labels.instance_label)(instance_index);
        let final_transform_key = if control.applies_final_transform() {
            "yes"
        } else {
            "no"
        };
        let final_transform_label = if control.applies_final_transform() {
            "Sim"
        } else {
            "Não"
        };
        let status_key = if control.is_disabled() {
            "disabled"
        } else {
            "enabled"
        };
        let status_label = if control.is_disabled() {
            "Eliminada"
        } else {
            "Ativa"
        };

        writeln!(
            writer,
            r#"<tr><td>{instance_index}</td><td>{pair_label}</td><td><code>{}</code></td><td>{}</td><td data-i18n="{final_transform_key}">{final_transform_label}</td><td data-i18n="{status_key}">{status_label}</td></tr>"#,
            control.format_value(),
            control.complete_rounds()
        )
        .expect("avalanche average control row must be written");
    }

    writeln!(
        writer,
        r#"</tbody>
</table>
</div>
</section>

<section id="media" class="panel">
<h2 data-i18n="averageTitle">Média de todas as execuções</h2>
<p data-i18n="averageText">As métricas desta seção mostram a média estatística entre execuções e o sumário combinado de todos os casos observados.</p>
<div class="metric-grid">
<div class="metric"><div class="label" data-i18n="runCount">Execuções</div><div class="value">{repetitions}</div></div>
<div class="metric"><div class="label" data-i18n="meanRunAverage">Média das médias</div><div class="value">{mean_run_average:.4}</div></div>
<div class="metric"><div class="label" data-i18n="minRunAverage">Menor média</div><div class="value">{min_run_average:.4}</div></div>
<div class="metric"><div class="label" data-i18n="maxRunAverage">Maior média</div><div class="value">{max_run_average:.4}</div></div>
<div class="metric"><div class="label" data-i18n="meanRunStddev">Média dos desvios</div><div class="value">{mean_run_stddev:.4}</div></div>
<div class="metric"><div class="label" data-i18n="combinedAverage">Média combinada</div><div class="value">{:.4}</div></div>
<div class="metric"><div class="label" data-i18n="combinedStddev">Desvio combinado</div><div class="value">{:.4}</div></div>
<div class="metric"><div class="label" data-i18n="combinedMin">Mínimo combinado</div><div class="value">{}</div></div>
<div class="metric"><div class="label" data-i18n="combinedMax">Máximo combinado</div><div class="value">{}</div></div>
</div>
</section>

<section id="execucoes" class="panel">
<h2 data-i18n="runsTitle">Resumo por execução</h2>
<p data-i18n="runsText">Cada linha corresponde a uma execução independente, com chave e nonce próprios. O caminho aponta para o HTML individual da execução.</p>
<div class="toolbar">
<input type="search" data-filter-table="runs-table" data-i18n-placeholder="filterRuns" placeholder="Filtrar por execução, chave, nonce ou caminho">
<span class="hint" data-i18n="filterHint">A busca filtra as linhas visíveis da tabela.</span>
</div>
<div class="table-wrap">
<table id="runs-table">
<thead>
<tr>
<th data-i18n="run">Execução</th>
<th class="text" data-i18n="reportFile">Relatório</th>
<th data-i18n="avgChanged">Média alterada</th>
<th data-i18n="stddev">Desvio padrão</th>
<th data-i18n="minChanged">Mínimo</th>
<th data-i18n="maxChanged">Máximo</th>
<th data-i18n="minPlaintextAvg">Menor média por plaintext</th>
<th data-i18n="maxPlaintextAvg">Maior média por plaintext</th>
<th class="text" data-i18n="userKey">Chave</th>
<th class="text" data-i18n="nonce">Nonce</th>
</tr>
</thead>
<tbody>"#,
        combined_summary.average_changed_bits(),
        combined_summary.standard_deviation(),
        combined_summary.min_changed_bits,
        combined_summary.max_changed_bits
    )
    .expect("avalanche average summary must be written");

    for result in results {
        writeln!(
            writer,
            r#"<tr><td>{:03}</td><td class="text"><code>{}</code></td><td>{:.4}</td><td>{:.4}</td><td>{}</td><td>{}</td><td>{:.4}</td><td>{:.4}</td><td class="text"><code>{}</code></td><td class="text"><code>{}</code></td></tr>"#,
            result.run_index,
            result.report_path,
            result.summary.average_changed_bits(),
            result.summary.standard_deviation(),
            result.summary.min_changed_bits,
            result.summary.max_changed_bits,
            result.summary.min_plaintext_average,
            result.summary.max_plaintext_average,
            format_hex(&result.user_key),
            format_hex(&result.message_nonce)
        )
        .expect("avalanche average run row must be written");
    }

    writeln!(
        writer,
        r#"</tbody>
</table>
</div>
</section>

<section id="faixas" class="panel">
<h2 data-i18n="rangesTitle">Faixas centrais combinadas</h2>
<p data-i18n="rangesText">As faixas agregam todas as inversões de todas as execuções.</p>
<div class="table-wrap">
<table>
<thead><tr><th data-i18n="range">Faixa</th><th data-i18n="rangeCases">Casos</th><th data-i18n="percent">Percentual</th></tr></thead>
<tbody>"#
    )
    .expect("avalanche average ranges section must be written");

    for radius in AVALANCHE_CENTRAL_RANGE_RADII {
        let start = AVALANCHE_EXPECTED_CHANGED_BITS - radius;
        let end = AVALANCHE_EXPECTED_CHANGED_BITS + radius;

        writeln!(
            writer,
            "<tr><td>{start}..={end}</td><td>{}</td><td>{:.4}</td></tr>",
            combined_summary.central_range_cases(radius),
            combined_summary.central_range_percent(radius)
        )
        .expect("avalanche average range row must be written");
    }

    writeln!(
        writer,
        r#"</tbody>
</table>
</div>
</section>

<section id="histograma" class="panel">
<h2 data-i18n="histogramTitle">Histograma combinado de bits alterados</h2>
<p data-i18n="histogramText">O histograma soma os buckets de todas as execuções.</p>
<div class="toolbar">
<input type="search" data-filter-table="histogram-table" data-i18n-placeholder="filterHistogram" placeholder="Filtrar por bits alterados, casos ou percentual">
<span class="hint" data-i18n="filterHint">A busca filtra as linhas visíveis da tabela.</span>
</div>
<div class="table-wrap">
<table id="histogram-table">
<thead><tr><th data-i18n="changedBits">Bits alterados</th><th data-i18n="cases">Casos</th><th data-i18n="percent">Percentual</th></tr></thead>
<tbody>"#
    )
    .expect("avalanche average histogram section must be written");

    for (changed_bits, count) in combined_summary.histogram.iter().enumerate() {
        if *count > 0 {
            let percent = *count as f64 * 100.0 / combined_summary.cases as f64;

            writeln!(
                writer,
                "<tr><td>{changed_bits}</td><td>{count}</td><td>{percent:.4}</td></tr>"
            )
            .expect("avalanche average histogram row must be written");
        }
    }

    writeln!(
        writer,
        r#"</tbody>
</table>
</div>
</section>

<script>
const translations = {{
    "pt-BR": {{
        title: "{}",
        intro: "{}",
        positionConvention: "A convenção de posição é 0 = bit mais significativo do bloco de 128 bits.",
        navMetadata: "Metadados",
        navControl: "Controle IDEA",
        navAverage: "Médias",
        navRuns: "Execuções",
        navRanges: "Faixas centrais",
        navHistogram: "Histograma",
        languageLabel: "Idioma",
        metadataTitle: "Metadados",
        metadataText: "Os valores abaixo identificam a série de execuções agregadas neste arquivo.",
        field: "Campo",
        value: "Valor",
        scope: "Escopo",
        transform: "Transformação",
        repetitions: "Repetições",
        repetitionsEnv: "Variável de repetições",
        threads: "Threads por execução",
        plaintexts: "Plaintexts por execução",
        totalPlaintexts: "Plaintexts totais",
        flipsPerPlaintext: "Inversões por plaintext",
        totalFlips: "Total de inversões",
        roundControl: "Vetor de controle das rodadas",
        enabledInstances: "Instâncias IDEA ativas",
        disabledInstances: "Instâncias IDEA eliminadas",
        controlTitle: "{}",
        controlText: "{}",
        instance: "Instância",
        pair: "Par processado",
        controlValue: "Valor",
        completeRounds: "Rodadas completas",
        finalTransform: "Transformação final",
        status: "Status",
        yes: "Sim",
        no: "Não",
        enabled: "Ativa",
        disabled: "Eliminada",
        averageTitle: "Média de todas as execuções",
        averageText: "As métricas desta seção mostram a média estatística entre execuções e o sumário combinado de todos os casos observados.",
        runCount: "Execuções",
        meanRunAverage: "Média das médias",
        minRunAverage: "Menor média",
        maxRunAverage: "Maior média",
        meanRunStddev: "Média dos desvios",
        combinedAverage: "Média combinada",
        combinedStddev: "Desvio combinado",
        combinedMin: "Mínimo combinado",
        combinedMax: "Máximo combinado",
        runsTitle: "Resumo por execução",
        runsText: "Cada linha corresponde a uma execução independente, com chave e nonce próprios. O caminho aponta para o HTML individual da execução.",
        run: "Execução",
        reportFile: "Relatório",
        avgChanged: "Média alterada",
        stddev: "Desvio padrão",
        minChanged: "Mínimo",
        maxChanged: "Máximo",
        minPlaintextAvg: "Menor média por plaintext",
        maxPlaintextAvg: "Maior média por plaintext",
        userKey: "Chave",
        nonce: "Nonce",
        rangesTitle: "Faixas centrais combinadas",
        rangesText: "As faixas agregam todas as inversões de todas as execuções.",
        range: "Faixa",
        rangeCases: "Casos",
        percent: "Percentual",
        histogramTitle: "Histograma combinado de bits alterados",
        histogramText: "O histograma soma os buckets de todas as execuções.",
        changedBits: "Bits alterados",
        filterRuns: "Filtrar por execução, chave, nonce ou caminho",
        filterHistogram: "Filtrar por bits alterados, casos ou percentual",
        filterHint: "A busca filtra as linhas visíveis da tabela."
    }},
    en: {{
        title: "{}",
        intro: "{}",
        positionConvention: "Position convention is 0 = most significant bit of the 128-bit block.",
        navMetadata: "Metadata",
        navControl: "IDEA control",
        navAverage: "Averages",
        navRuns: "Runs",
        navRanges: "Central ranges",
        navHistogram: "Histogram",
        languageLabel: "Language",
        metadataTitle: "Metadata",
        metadataText: "The values below identify the run series aggregated in this file.",
        field: "Field",
        value: "Value",
        scope: "Scope",
        transform: "Transform",
        repetitions: "Repetitions",
        repetitionsEnv: "Repetitions variable",
        threads: "Threads per run",
        plaintexts: "Plaintexts per run",
        totalPlaintexts: "Total plaintexts",
        flipsPerPlaintext: "Flips per plaintext",
        totalFlips: "Total flips",
        roundControl: "Round-control vector",
        enabledInstances: "Active IDEA instances",
        disabledInstances: "Eliminated IDEA instances",
        controlTitle: "{}",
        controlText: "{}",
        instance: "Instance",
        pair: "Processed pair",
        controlValue: "Value",
        completeRounds: "Complete rounds",
        finalTransform: "Final transform",
        status: "Status",
        yes: "Yes",
        no: "No",
        enabled: "Active",
        disabled: "Eliminated",
        averageTitle: "Average of all runs",
        averageText: "These metrics show the statistical average across runs and the combined summary of all observed cases.",
        runCount: "Runs",
        meanRunAverage: "Mean of averages",
        minRunAverage: "Lowest average",
        maxRunAverage: "Highest average",
        meanRunStddev: "Mean stddev",
        combinedAverage: "Combined average",
        combinedStddev: "Combined stddev",
        combinedMin: "Combined minimum",
        combinedMax: "Combined maximum",
        runsTitle: "Per-run summary",
        runsText: "Each row is an independent execution with its own key and nonce. The path points to that run's individual HTML report.",
        run: "Run",
        reportFile: "Report",
        avgChanged: "Average changed",
        stddev: "Standard deviation",
        minChanged: "Minimum",
        maxChanged: "Maximum",
        minPlaintextAvg: "Lowest per-plaintext average",
        maxPlaintextAvg: "Highest per-plaintext average",
        userKey: "Key",
        nonce: "Nonce",
        rangesTitle: "Combined central ranges",
        rangesText: "These ranges aggregate all flips from every run.",
        range: "Range",
        rangeCases: "Cases",
        percent: "Percent",
        histogramTitle: "Combined changed-bit histogram",
        histogramText: "The histogram sums the buckets from every run.",
        changedBits: "Changed bits",
        filterRuns: "Filter by run, key, nonce, or path",
        filterHistogram: "Filter by changed bits, cases, or percent",
        filterHint: "Search filters the visible table rows."
    }}
}};

function applyLanguage(language) {{
    const selected = translations[language] ? language : "pt-BR";
    document.documentElement.lang = selected;
    document.querySelectorAll("[data-i18n]").forEach((element) => {{
        const key = element.dataset.i18n;
        element.textContent = translations[selected][key] || element.textContent;
    }});
    document.querySelectorAll("[data-i18n-placeholder]").forEach((element) => {{
        const key = element.dataset.i18nPlaceholder;
        element.placeholder = translations[selected][key] || element.placeholder;
    }});
    localStorage.setItem("idea128-avalanche-summary-language", selected);
}}

const languageSelect = document.getElementById("language-select");
const savedLanguage = localStorage.getItem("idea128-avalanche-summary-language") || "pt-BR";
languageSelect.value = savedLanguage;
applyLanguage(savedLanguage);
languageSelect.addEventListener("change", () => applyLanguage(languageSelect.value));

document.querySelectorAll("input[data-filter-table]").forEach((input) => {{
    const table = document.getElementById(input.dataset.filterTable);
    const rows = Array.from(table.querySelectorAll("tbody tr"));
    input.addEventListener("input", () => {{
        const query = input.value.trim().toLowerCase();
        for (const row of rows) {{
            row.hidden = query.length > 0 && !row.textContent.toLowerCase().includes(query);
        }}
    }});
}});
</script>
</main>
</body>
</html>"#
    ,
        labels.average_title_pt,
        labels.average_intro_pt,
        labels.control_title_pt,
        labels.average_control_text_pt,
        labels.average_title_en,
        labels.average_intro_en,
        labels.control_title_en,
        labels.average_control_text_en
    )
    .expect("avalanche average report footer must be written");
}

fn process_avalanche_plaintexts(
    plaintexts: usize,
    instance_subkeys: [[u16; IDEA_SUBKEYS]; IDEA_INSTANCES],
    thread_index: usize,
    transform: fn([u8; BLOCK_BYTES], &[[u16; IDEA_SUBKEYS]; IDEA_INSTANCES]) -> [u8; BLOCK_BYTES],
) -> AvalancheWorkerResult {
    let mut summary = AvalancheSummary::new();
    let mut first_sample = None;

    for plaintext_index in 0..plaintexts {
        let mut plaintext = [0; BLOCK_BYTES];
        OsRng.fill_bytes(&mut plaintext);

        let baseline_ciphertext = transform(plaintext, &instance_subkeys);
        let mut plaintext_changed_sum = 0;

        for flipped_position in 0..BLOCK_BITS {
            let mutated_plaintext = flip_bit_zero_based(plaintext, flipped_position);
            let mutated_ciphertext = transform(mutated_plaintext, &instance_subkeys);
            let changed_bits = changed_bit_count(baseline_ciphertext, mutated_ciphertext);

            assert_ne!(mutated_plaintext, plaintext);
            assert_ne!(mutated_ciphertext, baseline_ciphertext);
            assert!(changed_bits > 0);

            summary.record(changed_bits);
            plaintext_changed_sum += changed_bits;
        }

        summary.record_plaintext_average(plaintext_changed_sum as f64 / BLOCK_BITS as f64);

        if thread_index == 0 && plaintext_index == 0 {
            first_sample = Some((plaintext, baseline_ciphertext));
        }
    }

    AvalancheWorkerResult {
        summary,
        first_sample,
    }
}

fn process_phase1_configurable_avalanche_plaintexts(
    plaintexts: usize,
    instance_subkeys: [[u16; IDEA_SUBKEYS]; IDEA_INSTANCES],
    round_control: Phase1IdeaRoundControl,
    thread_index: usize,
    rng_seed: u64,
) -> AvalancheWorkerResult {
    let mut summary = AvalancheSummary::new();
    let mut first_sample = None;
    let mut rng = StdRng::seed_from_u64(rng_seed);

    for plaintext_index in 0..plaintexts {
        let mut plaintext = [0; BLOCK_BYTES];
        rng.fill_bytes(&mut plaintext);

        let baseline_ciphertext = encrypt_phase1_with_instance_subkeys_control(
            plaintext,
            &instance_subkeys,
            round_control,
        );
        let mut plaintext_changed_sum = 0;

        for flipped_position in 0..BLOCK_BITS {
            let mutated_plaintext = flip_bit_zero_based(plaintext, flipped_position);
            let mutated_ciphertext = encrypt_phase1_with_instance_subkeys_control(
                mutated_plaintext,
                &instance_subkeys,
                round_control,
            );
            let changed_bits = changed_bit_count(baseline_ciphertext, mutated_ciphertext);

            assert_ne!(mutated_plaintext, plaintext);
            assert_ne!(mutated_ciphertext, baseline_ciphertext);
            assert!(changed_bits > 0);

            summary.record(changed_bits);
            plaintext_changed_sum += changed_bits;
        }

        summary.record_plaintext_average(plaintext_changed_sum as f64 / BLOCK_BITS as f64);

        if thread_index == 0 && plaintext_index == 0 {
            first_sample = Some((plaintext, baseline_ciphertext));
        }
    }

    AvalancheWorkerResult {
        summary,
        first_sample,
    }
}

fn process_phase2_configurable_avalanche_plaintexts(
    plaintexts: usize,
    instance_subkeys: [[u16; IDEA_SUBKEYS]; IDEA_INSTANCES],
    round_control: Phase1IdeaRoundControl,
    thread_index: usize,
    rng_seed: u64,
) -> AvalancheWorkerResult {
    let mut summary = AvalancheSummary::new();
    let mut first_sample = None;
    let mut rng = StdRng::seed_from_u64(rng_seed);

    for plaintext_index in 0..plaintexts {
        let mut plaintext = [0; BLOCK_BYTES];
        rng.fill_bytes(&mut plaintext);

        let baseline_ciphertext = encrypt_phase2_with_instance_subkeys_control(
            plaintext,
            &instance_subkeys,
            round_control,
        );
        let mut plaintext_changed_sum = 0;

        for flipped_position in 0..BLOCK_BITS {
            let mutated_plaintext = flip_bit_zero_based(plaintext, flipped_position);
            let mutated_ciphertext = encrypt_phase2_with_instance_subkeys_control(
                mutated_plaintext,
                &instance_subkeys,
                round_control,
            );
            let changed_bits = changed_bit_count(baseline_ciphertext, mutated_ciphertext);

            assert_ne!(mutated_plaintext, plaintext);
            assert_ne!(mutated_ciphertext, baseline_ciphertext);
            assert!(changed_bits > 0);

            summary.record(changed_bits);
            plaintext_changed_sum += changed_bits;
        }

        summary.record_plaintext_average(plaintext_changed_sum as f64 / BLOCK_BITS as f64);

        if thread_index == 0 && plaintext_index == 0 {
            first_sample = Some((plaintext, baseline_ciphertext));
        }
    }

    AvalancheWorkerResult {
        summary,
        first_sample,
    }
}

fn process_phase1_differential_plaintexts(
    plaintexts: usize,
    instance_subkeys: [[u16; IDEA_SUBKEYS]; IDEA_INSTANCES],
    input_delta: u128,
    thread_index: usize,
    rng_seed: u64,
) -> DifferentialWorkerResult {
    let mut summary = DifferentialSummary::new();
    let mut first_sample = None;
    let mut rng = StdRng::seed_from_u64(rng_seed);

    for plaintext_index in 0..plaintexts {
        let mut plaintext = [0; BLOCK_BYTES];
        rng.fill_bytes(&mut plaintext);

        let paired_plaintext = (u128::from_be_bytes(plaintext) ^ input_delta).to_be_bytes();
        let ciphertext = encrypt_phase1_with_instance_subkeys(plaintext, &instance_subkeys);
        let paired_ciphertext =
            encrypt_phase1_with_instance_subkeys(paired_plaintext, &instance_subkeys);
        let output_delta = u128::from_be_bytes(ciphertext) ^ u128::from_be_bytes(paired_ciphertext);

        assert_ne!(plaintext, paired_plaintext);
        assert_ne!(ciphertext, paired_ciphertext);
        assert_ne!(output_delta, 0);

        summary.record_output_delta(output_delta);

        if thread_index == 0 && plaintext_index == 0 {
            first_sample = Some(DifferentialSample {
                plaintext,
                paired_plaintext,
                ciphertext,
                paired_ciphertext,
                output_delta,
            });
        }
    }

    DifferentialWorkerResult {
        summary,
        first_sample,
    }
}

fn collect_phase1_differential_position_summary(
    plaintexts_per_input_delta: usize,
    threads: usize,
    instance_subkeys: [[u16; IDEA_SUBKEYS]; IDEA_INSTANCES],
    input_position: usize,
) -> DifferentialPositionResult {
    let input_delta = single_bit_delta_zero_based(input_position);
    let plaintexts_per_thread = plaintexts_per_input_delta / threads;
    let extra_plaintexts = plaintexts_per_input_delta % threads;
    let handles = (0..threads)
        .map(|thread_index| {
            let thread_plaintexts =
                plaintexts_per_thread + usize::from(thread_index < extra_plaintexts);
            let thread_subkeys = instance_subkeys;
            let rng_seed = OsRng.next_u64();

            thread::spawn(move || {
                process_phase1_differential_plaintexts(
                    thread_plaintexts,
                    thread_subkeys,
                    input_delta,
                    thread_index,
                    rng_seed,
                )
            })
        })
        .collect::<Vec<_>>();
    let mut summary = DifferentialSummary::new();
    let mut first_sample = None;

    for handle in handles {
        let worker = handle
            .join()
            .expect("phase 1 differential worker thread must finish successfully");

        if first_sample.is_none() {
            first_sample = worker.first_sample;
        }

        summary.merge(worker.summary);
    }

    DifferentialPositionResult {
        input_position,
        input_delta,
        summary,
        first_sample,
    }
}

fn write_phase1_single_plaintext_avalanche_report(
    path: &str,
    plaintext: [u8; BLOCK_BYTES],
    baseline_ciphertext: [u8; BLOCK_BYTES],
    user_key: &[u8; BLOCK_BYTES],
    message_nonce: &[u8; IDEA128_MESSAGE_NONCE_BYTES],
    idea_rounds: usize,
    records: &[AvalancheRecord],
    output_position_counts: &[usize; BLOCK_BITS],
) {
    create_dir_all("target/cryptanalysis").expect("cryptanalysis report directory must be created");

    let file = File::create(path).expect("phase 1 avalanche report file must be created");
    let mut writer = BufWriter::new(file);
    let (min_changed, max_changed, average_changed) = avalanche_summary_values(records);
    let output_position_summary =
        avalanche_output_position_summary_values(output_position_counts, records.len());

    writeln!(
        writer,
        r##"<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>IDEA-128 - Avalanche de um Plaintext na Fase 1</title>
<style>
:root {{
    color-scheme: light;
    --bg: #f6f7f9;
    --panel: #ffffff;
    --text: #18202a;
    --muted: #5c6673;
    --line: #d9dee7;
    --head: #edf1f7;
    --accent: #1d6fd8;
    --code: #f0f3f8;
}}
* {{ box-sizing: border-box; }}
body {{
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    line-height: 1.45;
}}
main {{
    width: min(1480px, calc(100vw - 32px));
    margin: 0 auto;
    padding: 24px 0 48px;
}}
h1, h2 {{ margin: 0 0 12px; line-height: 1.2; }}
h1 {{ font-size: 28px; }}
h2 {{ font-size: 20px; margin-top: 28px; }}
p {{ margin: 0 0 14px; color: var(--muted); }}
code {{
    background: var(--code);
    border: 1px solid var(--line);
    border-radius: 4px;
    padding: 1px 5px;
    font-family: ui-monospace, SFMono-Regular, Consolas, "Liberation Mono", monospace;
    font-size: 0.94em;
}}
.panel {{
    background: var(--panel);
    border: 1px solid var(--line);
    border-radius: 8px;
    padding: 16px;
    margin-top: 16px;
    box-shadow: 0 1px 2px rgb(0 0 0 / 0.04);
}}
.table-wrap {{
    border: 1px solid var(--line);
    border-radius: 8px;
    overflow: auto;
    max-height: 72vh;
    background: var(--panel);
}}
.table-wrap.compact {{ max-height: 420px; }}
table {{
    border-collapse: separate;
    border-spacing: 0;
    width: max-content;
    min-width: 100%;
    font-size: 13px;
}}
th, td {{
    border-right: 1px solid var(--line);
    border-bottom: 1px solid var(--line);
    padding: 7px 9px;
    text-align: right;
    white-space: nowrap;
}}
th {{
    position: sticky;
    top: 0;
    z-index: 2;
    background: var(--head);
    color: #243044;
    font-weight: 650;
}}
td.text, th.text {{ text-align: left; }}
tbody tr:nth-child(even) td {{ background: #fafbfc; }}
tbody tr:hover td {{ background: #eef6ff; }}
.metadata th {{ text-align: left; width: 260px; }}
.metadata td {{ text-align: left; white-space: normal; }}
.toolbar {{
    display: flex;
    gap: 10px;
    align-items: center;
    margin: 10px 0;
    flex-wrap: wrap;
}}
.toolbar input {{
    width: min(420px, 100%);
    border: 1px solid var(--line);
    border-radius: 6px;
    padding: 8px 10px;
    font: inherit;
}}
.hint {{ font-size: 13px; color: var(--muted); }}
.nav {{
    display: flex;
    gap: 8px;
    flex-wrap: wrap;
    margin-top: 14px;
}}
.nav a {{
    color: var(--accent);
    text-decoration: none;
    border: 1px solid var(--line);
    background: var(--panel);
    border-radius: 6px;
    padding: 6px 9px;
}}
.nav a:hover {{ border-color: var(--accent); }}
</style>
</head>
<body>
<main>
<h1>IDEA-128 - Avalanche de um Plaintext na Fase 1</h1>
<p>Este relatório executa o teste de avalanche de um único plaintext. Um bloco aleatório de 128 bits é cifrado somente pela fase 1 do IDEA-128. Em seguida, cada uma das 128 posições do plaintext é invertida individualmente, e a saída modificada é comparada com a saída base.</p>
<p>O parâmetro <code>IDEA128_PHASE1_IDEA_ROUNDS</code> controla quantas rodadas cada uma das 6 instâncias IDEA da fase 1 executa. O valor <code>0</code>, usado por padrão, significa IDEA completo em cada instância: 8 rodadas mais a transformação final, isto é, 8,5 rodadas. Valores de <code>1</code> a <code>8</code> executam somente aquela quantidade de rodadas completas, sem a transformação final.</p>
<p>O objetivo é observar quantos bits mudam na saída da fase 1 quando exatamente um bit do plaintext de entrada é alterado. A convenção de posição é <code>0 = bit mais significativo do bloco de 128 bits</code>.</p>
<nav class="nav">
<a href="#metadados">Metadados</a>
<a href="#sumario">Sumário</a>
<a href="#inversoes">Inversões por posição</a>
<a href="#frequencia-saida">Frequência por saída</a>
</nav>
"##
    )
    .expect("report header must be written");

    writeln!(
        writer,
        r#"<section id="metadados" class="panel">
<h2>Metadados</h2>
<p>Esta tabela mostra os dados sorteados para esta execução e a saída base produzida pela fase 1. Como plaintext, chave e nonce são aleatórios, execuções diferentes avaliam cenários diferentes.</p>
<div class="table-wrap compact">
<table class="metadata">
<thead><tr><th>Campo</th><th>Valor</th></tr></thead>
<tbody>
<tr><th>Escopo</th><td>Somente fase 1; XOR inicial, fase 2 e SUM final não são aplicados</td></tr>
<tr><th>Rodadas IDEA por instância</th><td><code>{}</code></td></tr>
<tr><th>Plaintext aleatório</th><td><code>{}</code></td></tr>
<tr><th>Chave aleatória de usuário</th><td><code>{}</code></td></tr>
<tr><th>Nonce aleatório da mensagem</th><td><code>{}</code></td></tr>
<tr><th>Saída base da fase 1</th><td><code>{}</code></td></tr>
<tr><th>Inversões testadas</th><td><code>{}</code></td></tr>
</tbody>
</table>
</div>
</section>
"#,
        format_idea_round_limit(idea_rounds),
        format_hex(&plaintext),
        format_hex(user_key),
        format_hex(message_nonce),
        format_hex(&baseline_ciphertext),
        records.len()
    )
    .expect("report metadata must be written");

    writeln!(
        writer,
        r#"<section id="sumario" class="panel">
<h2>Sumário</h2>
<p>O sumário apresenta o menor, maior e valor médio de bits alterados na saída da fase 1 após inverter um único bit do plaintext. Para um bloco de 128 bits, um comportamento bem difundido tende a ficar próximo de 64 bits alterados em média.</p>
<div class="table-wrap compact">
<table class="metadata">
<thead><tr><th>Métrica</th><th>Valor</th></tr></thead>
<tbody>
<tr><th>Casos</th><td>{}</td></tr>
<tr><th>Mínimo de bits alterados</th><td>{}</td></tr>
<tr><th>Máximo de bits alterados</th><td>{}</td></tr>
<tr><th>Média de bits alterados</th><td>{:.4}</td></tr>
</tbody>
</table>
</div>
</section>

<section id="inversoes" class="panel">
<h2>Inversões por posição</h2>
<p>Cada linha corresponde à inversão de um bit específico do plaintext. <code>Bits alterados</code> informa quantos bits da saída base mudaram. <code>Bits inalterados</code> é o complemento até 128. <code>Posições alteradas</code> lista os bits da saída que mudaram, usando a mesma convenção zero-based.</p>
<div class="toolbar">
<input type="search" data-filter-table="avalanche-table" placeholder="Filtrar por posição ou valor">
<span class="hint">A tabela tem rolagem horizontal e cabeçalho fixo.</span>
</div>
<div class="table-wrap">
<table id="avalanche-table">
<thead>
<tr><th>Bit invertido</th><th>Bits alterados</th><th>Bits inalterados</th><th class="text">Posições alteradas</th></tr>
</thead>
<tbody>"#,
        records.len(),
        min_changed,
        max_changed,
        average_changed
    )
    .expect("report summary must be written");

    for record in records {
        writeln!(
            writer,
            r#"<tr><td>{}</td><td>{}</td><td>{}</td><td class="text"><code>{}</code></td></tr>"#,
            record.flipped_position,
            record.changed_bits,
            record.unchanged_bits,
            format_positions(&record.changed_positions)
        )
        .expect("avalanche record row must be written");
    }

    writeln!(
        writer,
        r#"</tbody>
</table>
</div>
</section>

<section id="frequencia-saida" class="panel">
<h2>Frequência por posição de saída</h2>
<p>Esta tabela agrega as 128 inversões do plaintext e conta quantas vezes cada posição de saída mudou. Por exemplo, se a posição de saída <code>0</code> aparece com contagem <code>70</code>, isso significa que ela mudou em 70 das 128 inversões de bit testadas. A coluna <code>Percentual</code> é calculada sobre as 128 inversões. Valores muito acima ou abaixo de 50% podem indicar um viés local interessante para investigação.</p>
<div class="table-wrap compact">
<table class="metadata">
<thead><tr><th>Métrica</th><th>Valor</th></tr></thead>
<tbody>
<tr><th>Casos por posição</th><td>{}</td></tr>
<tr><th>Menor contagem</th><td>posição {} com {} alterações</td></tr>
<tr><th>Menor percentual</th><td>{:.4}%</td></tr>
<tr><th>Maior contagem</th><td>posição {} com {} alterações</td></tr>
<tr><th>Maior percentual</th><td>{:.4}%</td></tr>
<tr><th>Contagem média</th><td>{:.4}</td></tr>
</tbody>
</table>
</div>
<div class="toolbar">
<input type="search" data-filter-table="output-frequency-table" placeholder="Filtrar por posição, contagem ou percentual">
<span class="hint">A tabela tem uma linha para cada bit de saída.</span>
</div>
<div class="table-wrap compact">
<table id="output-frequency-table">
<thead>
<tr><th>Posição de saída</th><th>Contagem</th><th>Percentual</th></tr>
</thead>
<tbody>"#
        ,
        records.len(),
        output_position_summary.min_position,
        output_position_summary.min_count,
        output_position_summary.min_percent,
        output_position_summary.max_position,
        output_position_summary.max_count,
        output_position_summary.max_percent,
        output_position_summary.average_count
    )
    .expect("output frequency section must be written");

    for (output_position, count) in output_position_counts.iter().enumerate() {
        let percent = *count as f64 * 100.0 / records.len() as f64;

        writeln!(
            writer,
            "<tr><td>{output_position}</td><td>{count}</td><td>{percent:.4}</td></tr>"
        )
        .expect("output frequency row must be written");
    }

    writeln!(
        writer,
        r#"</tbody>
</table>
</div>
</section>

<script>
document.querySelectorAll("input[data-filter-table]").forEach((input) => {{
    const table = document.getElementById(input.dataset.filterTable);
    const rows = Array.from(table.querySelectorAll("tbody tr"));
    input.addEventListener("input", () => {{
        const query = input.value.trim().toLowerCase();
        for (const row of rows) {{
            row.hidden = query.length > 0 && !row.textContent.toLowerCase().includes(query);
        }}
    }});
}});
</script>
</main>
</body>
</html>"#
    )
    .expect("report footer must be written");
}

fn write_phase1_differential_position_walk_report(
    path: &str,
    position_results: &[DifferentialPositionResult],
    global_summary: &DifferentialSummary,
    plaintexts_per_input_delta: usize,
    threads: usize,
    user_key: &[u8; BLOCK_BYTES],
    message_nonce: &[u8; IDEA128_MESSAGE_NONCE_BYTES],
) {
    create_dir_all("target/cryptanalysis").expect("cryptanalysis report directory must be created");

    let file = File::create(path).expect("phase 1 differential report file must be created");
    let mut writer = BufWriter::new(file);

    writeln!(
        writer,
        r##"<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>IDEA-128 - Relatório Diferencial da Fase 1</title>
<style>
:root {{
    color-scheme: light;
    --bg: #f6f7f9;
    --panel: #ffffff;
    --text: #18202a;
    --muted: #5c6673;
    --line: #d9dee7;
    --head: #edf1f7;
    --accent: #1d6fd8;
    --code: #f0f3f8;
}}
* {{ box-sizing: border-box; }}
body {{
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    line-height: 1.45;
}}
main {{
    width: min(1680px, calc(100vw - 32px));
    margin: 0 auto;
    padding: 24px 0 48px;
}}
h1, h2 {{ margin: 0 0 12px; line-height: 1.2; }}
h1 {{ font-size: 28px; }}
h2 {{ font-size: 20px; margin-top: 28px; }}
p {{ margin: 0 0 14px; color: var(--muted); }}
code {{
    background: var(--code);
    border: 1px solid var(--line);
    border-radius: 4px;
    padding: 1px 5px;
    font-family: ui-monospace, SFMono-Regular, Consolas, "Liberation Mono", monospace;
    font-size: 0.94em;
}}
.panel {{
    background: var(--panel);
    border: 1px solid var(--line);
    border-radius: 8px;
    padding: 16px;
    margin-top: 16px;
    box-shadow: 0 1px 2px rgb(0 0 0 / 0.04);
}}
.table-wrap {{
    border: 1px solid var(--line);
    border-radius: 8px;
    overflow: auto;
    max-height: 72vh;
    background: var(--panel);
}}
.table-wrap.compact {{ max-height: 420px; }}
table {{
    border-collapse: separate;
    border-spacing: 0;
    width: max-content;
    min-width: 100%;
    font-size: 13px;
}}
th, td {{
    border-right: 1px solid var(--line);
    border-bottom: 1px solid var(--line);
    padding: 7px 9px;
    text-align: right;
    white-space: nowrap;
}}
th:first-child, td:first-child {{ border-left: 0; }}
th {{
    position: sticky;
    top: 0;
    z-index: 2;
    background: var(--head);
    color: #243044;
    font-weight: 650;
}}
td.text, th.text {{ text-align: left; }}
tbody tr:nth-child(even) td {{ background: #fafbfc; }}
tbody tr:hover td {{ background: #eef6ff; }}
.metadata th {{ text-align: left; width: 260px; }}
.metadata td {{ text-align: left; white-space: normal; }}
.toolbar {{
    display: flex;
    gap: 10px;
    align-items: center;
    margin: 10px 0;
    flex-wrap: wrap;
}}
.toolbar input {{
    width: min(420px, 100%);
    border: 1px solid var(--line);
    border-radius: 6px;
    padding: 8px 10px;
    font: inherit;
}}
.hint {{ font-size: 13px; color: var(--muted); }}
.nav {{
    display: flex;
    gap: 8px;
    flex-wrap: wrap;
    margin-top: 14px;
}}
.nav a {{
    color: var(--accent);
    text-decoration: none;
    border: 1px solid var(--line);
    background: var(--panel);
    border-radius: 6px;
    padding: 6px 9px;
}}
.nav a:hover {{ border-color: var(--accent); }}
</style>
</head>
<body>
<main>
<h1>IDEA-128 - Relatório Diferencial da Fase 1</h1>
<p>Este relatório testa todas as 128 diferenças de entrada de um único bit, representadas por <code>Delta P</code>, usando somente a fase 1 do IDEA-128. A cada execução do teste, uma nova chave de usuário, um novo nonce e novos textos claros aleatórios são sorteados. Para cada posição de entrada, são gerados pares <code>P</code> e <code>P XOR Delta P</code>; em seguida são calculados <code>C = fase1(P)</code>, <code>C* = fase1(P XOR Delta P)</code> e <code>Delta C = C XOR C*</code>.</p>
<p>O objetivo é verificar se alguma posição de entrada produz viés diferencial perceptível na saída. Em um comportamento ideal, a média de bits alterados em <code>Delta C</code> deve ficar próxima de 64 em um bloco de 128 bits, e cada bit de saída deve mudar perto de 50% das vezes.</p>
<nav class="nav">
<a href="#metadados">Metadados</a>
<a href="#resumo-posicao">Resumo por posição</a>
<a href="#matriz-vies">Matriz de viés</a>
<a href="#histograma">Histograma</a>
<a href="#sumario-geral">Sumário geral</a>
</nav>
"##
    )
    .expect("report header must be written");

    writeln!(
        writer,
        r#"<section id="metadados" class="panel">
<h2>Metadados</h2>
<p>Esta tabela identifica os parâmetros sorteados para esta execução. Como a chave, o nonce e os textos claros mudam a cada rodada, execuções diferentes avaliam conjuntos diferentes de dados.</p>
<div class="table-wrap compact">
<table class="metadata">
<thead><tr><th>Campo</th><th>Valor</th></tr></thead>
<tbody>
<tr><th>Convenção de posição</th><td><code>0 = bit mais significativo do bloco de 128 bits</code></td></tr>
<tr><th>Escopo</th><td>Somente fase 1; XOR inicial, fase 2 e SUM final não são aplicados</td></tr>
<tr><th>Chave aleatória de usuário</th><td><code>{}</code></td></tr>
<tr><th>Nonce aleatório da mensagem</th><td><code>{}</code></td></tr>
<tr><th>Threads</th><td><code>{threads}</code></td></tr>
<tr><th>Posições de entrada</th><td><code>{}</code></td></tr>
<tr><th>Pares por posição de entrada</th><td><code>{plaintexts_per_input_delta}</code></td></tr>
<tr><th>Total de pares</th><td><code>{}</code></td></tr>
</tbody>
</table>
</div>
</section>
"#,
        format_hex(user_key),
        format_hex(message_nonce),
        position_results.len(),
        global_summary.pairs
    )
    .expect("report metadata must be written");

    writeln!(
        writer,
        r#"<section id="resumo-posicao" class="panel">
<h2>Resumo por posição de Delta P</h2>
<p>Cada linha resume um valor de <code>Delta P</code> com um único bit ligado. As colunas <code>Min</code>, <code>Max</code>, <code>Média</code> e <code>Desvio padrão</code> descrevem o peso de Hamming de <code>Delta C</code>. As colunas de faixa central mostram o percentual de casos em que a quantidade de bits alterados ficou dentro de cada intervalo ao redor de 64. As colunas de saída indicam quais bits de saída tiveram menor viés, maior viés positivo e maior viés absoluto.</p>
<div class="toolbar">
<input type="search" data-filter-table="summary-table" placeholder="Filtrar resumo por posição, delta ou valor">
<span class="hint">A tabela tem rolagem horizontal e cabeçalho fixo.</span>
</div>
<div class="table-wrap">
<table id="summary-table">
<thead>
<tr>
<th>Entrada</th>
<th class="text">Delta P</th>
<th>Pares</th>
<th>Min</th>
<th>Max</th>
<th>Média</th>
<th>Desvio padrão</th>
<th>48..80 %</th>
<th>52..76 %</th>
<th>56..72 %</th>
<th>60..68 %</th>
<th>Saída mínima</th>
<th>Viés mínimo %</th>
<th>Saída máxima</th>
<th>Viés máximo %</th>
<th>Saída maior |viés|</th>
<th>Maior |viés| %</th>
</tr>
</thead>
<tbody>"#
    )
    .expect("report table header must be written");

    for result in position_results {
        let (min_bit, max_bit, max_abs_bit) = result
            .summary
            .output_bit_bias_extremes(result.input_position);

        writeln!(
            writer,
            r#"<tr><td>{}</td><td class="text"><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{:.4}</td><td>{:.4}</td><td>{:.4}</td><td>{:.4}</td><td>{:.4}</td><td>{:.4}</td><td>{}</td><td>{:.4}</td><td>{}</td><td>{:.4}</td><td>{}</td><td>{:.4}</td></tr>"#,
            result.input_position,
            format_u128_hex(result.input_delta),
            result.summary.pairs,
            result.summary.min_changed_bits,
            result.summary.max_changed_bits,
            result.summary.average_changed_bits(),
            result.summary.standard_deviation(),
            result.summary.central_range_percent(16),
            result.summary.central_range_percent(12),
            result.summary.central_range_percent(8),
            result.summary.central_range_percent(4),
            min_bit.output_position,
            min_bit.bias,
            max_bit.output_position,
            max_bit.bias,
            max_abs_bit.output_position,
            max_abs_bit.bias,
        )
        .expect("per-input differential summary must be written");
    }

    writeln!(
        writer,
        r#"</tbody>
</table>
</div>
</section>

<section id="matriz-vies" class="panel">
<h2>Matriz de viés por bit de saída</h2>
<p>Cada linha cruza uma posição de entrada com uma posição de saída. <code>Contagem</code> é o número de vezes que aquele bit de saída mudou quando o <code>Delta P</code> indicado foi aplicado. <code>Percentual</code> é essa contagem dividida pelos pares testados para a posição. <code>Viés</code> é <code>Percentual - 50%</code>; valores próximos de zero indicam comportamento próximo do esperado para uma saída aleatória.</p>
<div class="toolbar">
<input type="search" data-filter-table="bias-table" placeholder="Filtrar matriz por entrada, saída, contagem ou viés">
<span class="hint">São 16.384 linhas; use a busca e a rolagem.</span>
</div>
<div class="table-wrap">
<table id="bias-table">
<thead>
<tr><th>Entrada</th><th>Saída</th><th>Contagem</th><th>Percentual</th><th>Viés</th></tr>
</thead>
<tbody>"#
    )
    .expect("report section must be written");

    for result in position_results {
        for output_position in 0..BLOCK_BITS {
            let bit_bias = result
                .summary
                .output_bit_bias(result.input_position, output_position);
            writeln!(
                writer,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{:.4}</td><td>{:.4}</td></tr>",
                bit_bias.input_position,
                bit_bias.output_position,
                bit_bias.count,
                bit_bias.percent,
                bit_bias.bias
            )
            .expect("output-bit bias matrix row must be written");
        }
    }

    writeln!(
        writer,
        r#"</tbody>
</table>
</div>
</section>

<section id="histograma" class="panel">
<h2>Histograma de Hamming por Delta P</h2>
<p>Esta tabela mostra, para cada posição de entrada, quantos pares produziram exatamente uma certa quantidade de bits alterados em <code>Delta C</code>. A coluna <code>Bits alterados</code> é o peso de Hamming de <code>Delta C</code>; a coluna <code>Contagem</code> informa quantas vezes esse peso apareceu.</p>
<div class="toolbar">
<input type="search" data-filter-table="histogram-table" placeholder="Filtrar histograma por entrada, bits alterados ou contagem">
<span class="hint">Apenas buckets com contagem maior que zero são gravados.</span>
</div>
<div class="table-wrap">
<table id="histogram-table">
<thead>
<tr><th>Entrada</th><th>Bits alterados</th><th>Contagem</th></tr>
</thead>
<tbody>"#
    )
    .expect("report section must be written");

    for result in position_results {
        for (changed_bits, count) in result.summary.hamming_histogram.iter().enumerate() {
            if *count > 0 {
                writeln!(
                    writer,
                    "<tr><td>{}</td><td>{changed_bits}</td><td>{count}</td></tr>",
                    result.input_position
                )
                .expect("hamming histogram row must be written");
            }
        }
    }

    writeln!(
        writer,
        r#"</tbody>
</table>
</div>
</section>

<section id="sumario-geral" class="panel">
<h2>Sumário geral</h2>
<p>Este sumário agrega todas as posições de entrada. Ele permite verificar rapidamente se o conjunto completo dos experimentos permaneceu centrado no comportamento esperado: cerca de 64 bits alterados em média e desvio padrão próximo de 5,66.</p>
<div class="table-wrap compact">
<table class="metadata">
<thead><tr><th>Métrica</th><th>Valor</th></tr></thead>
<tbody>
<tr><th>Pares</th><td>{}</td></tr>
<tr><th>Mínimo de bits alterados</th><td>{}</td></tr>
<tr><th>Máximo de bits alterados</th><td>{}</td></tr>
<tr><th>Média de bits alterados</th><td>{:.4}</td></tr>
<tr><th>Desvio padrão dos bits alterados</th><td>{:.4}</td></tr>"#,
        global_summary.pairs,
        global_summary.min_changed_bits,
        global_summary.max_changed_bits,
        global_summary.average_changed_bits(),
        global_summary.standard_deviation()
    )
    .expect("global summary must be written");

    for radius in AVALANCHE_CENTRAL_RANGE_RADII {
        let start = AVALANCHE_EXPECTED_CHANGED_BITS - radius;
        let end = AVALANCHE_EXPECTED_CHANGED_BITS + radius;

        writeln!(
            writer,
            "<tr><th>Faixa central {}..={} %</th><td>{:.4}</td></tr>",
            start,
            end,
            global_summary.central_range_percent(radius)
        )
        .expect("global central range must be written");
    }

    writeln!(
        writer,
        r#"</tbody>
</table>
</div>
</section>

<script>
document.querySelectorAll("input[data-filter-table]").forEach((input) => {{
    const table = document.getElementById(input.dataset.filterTable);
    const rows = Array.from(table.querySelectorAll("tbody tr"));
    input.addEventListener("input", () => {{
        const query = input.value.trim().toLowerCase();
        for (const row of rows) {{
            row.hidden = query.length > 0 && !row.textContent.toLowerCase().includes(query);
        }}
    }});
}});
</script>
</main>
</body>
</html>"#
    )
    .expect("report footer must be written");
}

fn process_phase1_position_bias_plaintexts(
    plaintexts: usize,
    instance_subkeys: [[u16; IDEA_SUBKEYS]; IDEA_INSTANCES],
    thread_index: usize,
    rng_seed: u64,
) -> PositionBiasWorkerResult {
    let mut summary = PositionBiasSummary::new();
    let mut first_sample = None;
    let mut rng = StdRng::seed_from_u64(rng_seed);

    for plaintext_index in 0..plaintexts {
        let mut plaintext = [0; BLOCK_BYTES];
        rng.fill_bytes(&mut plaintext);

        let baseline_ciphertext =
            encrypt_phase1_with_instance_subkeys(plaintext, &instance_subkeys);

        for flipped_position in 0..BLOCK_BITS {
            let mutated_plaintext = flip_bit_zero_based(plaintext, flipped_position);
            let mutated_ciphertext =
                encrypt_phase1_with_instance_subkeys(mutated_plaintext, &instance_subkeys);
            let difference =
                u128::from_be_bytes(baseline_ciphertext) ^ u128::from_be_bytes(mutated_ciphertext);

            summary.record_difference(flipped_position, difference);
        }

        summary.cases_per_input_bit += 1;

        if thread_index == 0 && plaintext_index == 0 {
            first_sample = Some((plaintext, baseline_ciphertext));
        }
    }

    PositionBiasWorkerResult {
        summary,
        first_sample,
    }
}

fn collect_phase1_diffusion_records(subkeys: &[u16; IDEA_SUBKEYS]) -> Vec<DiffusionRecord> {
    let mut records = Vec::with_capacity(BLOCK_BITS * 2);

    for input_position in 1..=BLOCK_BITS {
        let plaintext = block_with_single_one(input_position);
        records.push(analyze_phase1_block(
            "single_one",
            input_position,
            plaintext,
            &subkeys,
        ));
    }

    for input_position in 1..=BLOCK_BITS {
        let plaintext = block_with_single_zero(input_position);
        records.push(analyze_phase1_block(
            "single_zero",
            input_position,
            plaintext,
            &subkeys,
        ));
    }

    assert_eq!(records.len(), BLOCK_BITS * 2);
    records
}

fn collect_phase1_diffusion_records_with_instance_subkeys(
    instance_subkeys: &[[u16; IDEA_SUBKEYS]; IDEA_INSTANCES],
) -> Vec<DiffusionRecord> {
    let mut records = Vec::with_capacity(BLOCK_BITS * 2);

    for input_position in 1..=BLOCK_BITS {
        let plaintext = block_with_single_one(input_position);
        records.push(analyze_phase1_block_with_instance_subkeys(
            "single_one",
            input_position,
            plaintext,
            instance_subkeys,
        ));
    }

    for input_position in 1..=BLOCK_BITS {
        let plaintext = block_with_single_zero(input_position);
        records.push(analyze_phase1_block_with_instance_subkeys(
            "single_zero",
            input_position,
            plaintext,
            instance_subkeys,
        ));
    }

    assert_eq!(records.len(), BLOCK_BITS * 2);
    records
}

fn print_phase1_diffusion_records(
    title: &str,
    subkey_description: &str,
    records: &[DiffusionRecord],
) {
    println!("{title}");
    println!("position convention: 1 = most significant bit of the 128-bit block");
    println!("{subkey_description}");
    println!("scope: phase 1 only; initial XOR and final SUM are not applied");
    println!("tested blocks: {}", records.len());

    print_summary("single_one", &records);
    print_summary("single_zero", &records);

    for record in records {
        assert_eq!(record.one_positions.len(), record.ones);
        assert_eq!(record.zero_positions.len(), record.zeros);
        assert_eq!(record.ones + record.zeros, BLOCK_BITS);

        println!(
            "{} input_position={:03} ones={:03} zeros={:03} one_positions={} zero_positions={}",
            record.input_kind,
            record.input_position,
            record.ones,
            record.zeros,
            format_positions(&record.one_positions),
            format_positions(&record.zero_positions)
        );
    }
}

fn print_summary(input_kind: &'static str, records: &[DiffusionRecord]) {
    let matching = records
        .iter()
        .filter(|record| record.input_kind == input_kind)
        .collect::<Vec<_>>();

    let min_ones = matching
        .iter()
        .map(|record| record.ones)
        .min()
        .expect("summary requires at least one record");
    let max_ones = matching
        .iter()
        .map(|record| record.ones)
        .max()
        .expect("summary requires at least one record");
    let average_ones =
        matching.iter().map(|record| record.ones).sum::<usize>() as f64 / matching.len() as f64;

    println!(
        "summary kind={input_kind} cases={} min_ones={min_ones} max_ones={max_ones} average_ones={average_ones:.2}",
        matching.len()
    );
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DiffusionRecord {
    input_kind: &'static str,
    input_position: usize,
    ones: usize,
    zeros: usize,
    one_positions: Vec<usize>,
    zero_positions: Vec<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AvalancheRecord {
    flipped_position: usize,
    changed_bits: usize,
    unchanged_bits: usize,
    changed_positions: Vec<usize>,
}

#[derive(Debug, Clone, Copy)]
struct AvalancheReportLabels<'a> {
    single_title_pt: &'a str,
    single_title_en: &'a str,
    single_intro_pt: &'a str,
    single_intro_en: &'a str,
    average_title_pt: &'a str,
    average_title_en: &'a str,
    average_intro_pt: &'a str,
    average_intro_en: &'a str,
    control_title_pt: &'a str,
    control_title_en: &'a str,
    control_text_pt: &'a str,
    control_text_en: &'a str,
    average_control_text_pt: &'a str,
    average_control_text_en: &'a str,
    plaintexts_env: &'a str,
    threads_env: &'a str,
    repetitions_env: &'a str,
    round_control_env: &'a str,
    instance_label: fn(usize) -> &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Phase1IdeaRoundControl {
    instances: [IdeaRoundControl; PHASE1_IDEA_INSTANCES],
}

impl Phase1IdeaRoundControl {
    fn full() -> Self {
        Self {
            instances: [IdeaRoundControl::full(); PHASE1_IDEA_INSTANCES],
        }
    }

    fn format_vector(self) -> String {
        let values = self
            .instances
            .iter()
            .map(|control| control.format_value())
            .collect::<Vec<_>>()
            .join(", ");

        format!("[{values}]")
    }

    fn format_env_value(self) -> String {
        let values = self
            .instances
            .iter()
            .map(|control| control.format_value())
            .collect::<Vec<_>>()
            .join(",");

        format!("[{values}]")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct IdeaRoundControl {
    half_steps: u8,
}

impl IdeaRoundControl {
    fn full() -> Self {
        Self { half_steps: 17 }
    }

    fn complete_rounds(self) -> usize {
        usize::from(self.half_steps / 2)
    }

    fn applies_final_transform(self) -> bool {
        self.half_steps % 2 == 1
    }

    fn is_disabled(self) -> bool {
        self.half_steps == 0
    }

    fn format_value(self) -> String {
        match (self.complete_rounds(), self.applies_final_transform()) {
            (rounds, false) => rounds.to_string(),
            (0, true) => "0.5".to_string(),
            (rounds, true) => format!("{rounds}.5"),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
struct AvalancheWorkerResult {
    summary: AvalancheSummary,
    first_sample: Option<([u8; BLOCK_BYTES], [u8; BLOCK_BYTES])>,
}

#[derive(Debug, Clone, PartialEq)]
struct AvalancheRunResult {
    run_index: usize,
    report_path: String,
    user_key: [u8; BLOCK_BYTES],
    message_nonce: [u8; IDEA128_MESSAGE_NONCE_BYTES],
    first_plaintext: [u8; BLOCK_BYTES],
    first_output: [u8; BLOCK_BYTES],
    summary: AvalancheSummary,
}

#[derive(Debug, Clone, PartialEq)]
struct ParametricAvalancheWorkerResult {
    summary: AvalancheSummary,
    input_summaries: Vec<AvalancheSummary>,
    output_position_counts: [usize; BLOCK_BITS],
    first_sample: Option<([u8; BLOCK_BYTES], [u8; BLOCK_BYTES])>,
}

#[derive(Debug, Clone, PartialEq)]
struct ParametricAvalancheResult {
    summary: AvalancheSummary,
    input_summaries: Vec<AvalancheSummary>,
    output_position_counts: [usize; BLOCK_BITS],
    first_sample: Option<([u8; BLOCK_BYTES], [u8; BLOCK_BYTES])>,
}

#[derive(Debug, Clone, PartialEq)]
struct PositionBiasWorkerResult {
    summary: PositionBiasSummary,
    first_sample: Option<([u8; BLOCK_BYTES], [u8; BLOCK_BYTES])>,
}

#[derive(Debug, Clone, PartialEq)]
struct DifferentialWorkerResult {
    summary: DifferentialSummary,
    first_sample: Option<DifferentialSample>,
}

#[derive(Debug, Clone, PartialEq)]
struct DifferentialPositionResult {
    input_position: usize,
    input_delta: u128,
    summary: DifferentialSummary,
    first_sample: Option<DifferentialSample>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DifferentialSample {
    plaintext: [u8; BLOCK_BYTES],
    paired_plaintext: [u8; BLOCK_BYTES],
    ciphertext: [u8; BLOCK_BYTES],
    paired_ciphertext: [u8; BLOCK_BYTES],
    output_delta: u128,
}

#[derive(Debug, Clone, PartialEq)]
struct DifferentialSummary {
    pairs: usize,
    min_changed_bits: usize,
    max_changed_bits: usize,
    changed_bits_sum: usize,
    changed_bits_square_sum: usize,
    hamming_histogram: [usize; BLOCK_BITS + 1],
    output_bit_changed_counts: [usize; BLOCK_BITS],
}

impl DifferentialSummary {
    fn new() -> Self {
        Self {
            pairs: 0,
            min_changed_bits: BLOCK_BITS,
            max_changed_bits: 0,
            changed_bits_sum: 0,
            changed_bits_square_sum: 0,
            hamming_histogram: [0; BLOCK_BITS + 1],
            output_bit_changed_counts: [0; BLOCK_BITS],
        }
    }

    fn record_output_delta(&mut self, output_delta: u128) {
        let changed_bits = output_delta.count_ones() as usize;

        self.pairs += 1;
        self.min_changed_bits = self.min_changed_bits.min(changed_bits);
        self.max_changed_bits = self.max_changed_bits.max(changed_bits);
        self.changed_bits_sum += changed_bits;
        self.changed_bits_square_sum += changed_bits * changed_bits;
        self.hamming_histogram[changed_bits] += 1;

        let mut difference = output_delta;
        while difference != 0 {
            let output_position = BLOCK_BITS - 1 - difference.trailing_zeros() as usize;
            self.output_bit_changed_counts[output_position] += 1;
            difference &= difference - 1;
        }
    }

    fn merge(&mut self, other: Self) {
        if other.pairs == 0 {
            return;
        }

        self.pairs += other.pairs;
        self.min_changed_bits = self.min_changed_bits.min(other.min_changed_bits);
        self.max_changed_bits = self.max_changed_bits.max(other.max_changed_bits);
        self.changed_bits_sum += other.changed_bits_sum;
        self.changed_bits_square_sum += other.changed_bits_square_sum;

        for (target, source) in self
            .hamming_histogram
            .iter_mut()
            .zip(other.hamming_histogram)
        {
            *target += source;
        }

        for (target, source) in self
            .output_bit_changed_counts
            .iter_mut()
            .zip(other.output_bit_changed_counts)
        {
            *target += source;
        }
    }

    fn average_changed_bits(&self) -> f64 {
        self.changed_bits_sum as f64 / self.pairs as f64
    }

    fn standard_deviation(&self) -> f64 {
        let average = self.average_changed_bits();
        let square_average = self.changed_bits_square_sum as f64 / self.pairs as f64;

        (square_average - average * average).sqrt()
    }

    fn central_range_cases(&self, radius: usize) -> usize {
        let start = AVALANCHE_EXPECTED_CHANGED_BITS - radius;
        let end = AVALANCHE_EXPECTED_CHANGED_BITS + radius;

        self.hamming_histogram[start..=end].iter().sum()
    }

    fn central_range_percent(&self, radius: usize) -> f64 {
        self.central_range_cases(radius) as f64 * 100.0 / self.pairs as f64
    }

    fn output_bit_bias(
        &self,
        input_position: usize,
        output_position: usize,
    ) -> PositionBiasExtreme {
        let count = self.output_bit_changed_counts[output_position];
        let percent = count as f64 * 100.0 / self.pairs as f64;

        PositionBiasExtreme {
            input_position,
            output_position,
            count,
            percent,
            bias: percent - 50.0,
        }
    }

    fn output_bit_bias_extremes(
        &self,
        input_position: usize,
    ) -> (
        PositionBiasExtreme,
        PositionBiasExtreme,
        PositionBiasExtreme,
    ) {
        let mut min = PositionBiasExtreme::new_high();
        let mut max = PositionBiasExtreme::new_low();
        let mut max_abs = PositionBiasExtreme::new_low();

        for output_position in 0..BLOCK_BITS {
            let current = self.output_bit_bias(input_position, output_position);

            if current.percent < min.percent {
                min = current;
            }

            if current.percent > max.percent {
                max = current;
            }

            if current.bias.abs() > max_abs.bias.abs() {
                max_abs = current;
            }
        }

        (min, max, max_abs)
    }

    fn print(&self, input_position: Option<usize>) {
        assert!(self.pairs > 0);

        println!("differential pairs={}", self.pairs);
        println!("differential output_delta_multiplicity=not_tracked");
        println!(
            "differential hamming min_changed_bits={} max_changed_bits={} average_changed_bits={:.2} stddev_changed_bits={:.2}",
            self.min_changed_bits,
            self.max_changed_bits,
            self.average_changed_bits(),
            self.standard_deviation()
        );

        for radius in AVALANCHE_CENTRAL_RANGE_RADII {
            let start = AVALANCHE_EXPECTED_CHANGED_BITS - radius;
            let end = AVALANCHE_EXPECTED_CHANGED_BITS + radius;

            println!(
                "differential central_range radius=+-{radius:02} changed_bits={start}..={end} cases={} percent={:.4}%",
                self.central_range_cases(radius),
                self.central_range_percent(radius)
            );
        }

        let bias_input_position = input_position.unwrap_or(usize::MAX);
        let (min_bit, max_bit, max_abs_bit) = self.output_bit_bias_extremes(bias_input_position);
        println!(
            "differential output_bit_min output={} count={} percent={:.4}% bias={:.4}%",
            min_bit.output_position, min_bit.count, min_bit.percent, min_bit.bias
        );
        println!(
            "differential output_bit_max output={} count={} percent={:.4}% bias={:.4}%",
            max_bit.output_position, max_bit.count, max_bit.percent, max_bit.bias
        );
        println!(
            "differential output_bit_max_abs output={} count={} percent={:.4}% bias={:.4}%",
            max_abs_bit.output_position, max_abs_bit.count, max_abs_bit.percent, max_abs_bit.bias
        );
        println!(
            "differential hamming_histogram changed_bits=count: {}",
            format_histogram(&self.hamming_histogram)
        );
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PositionBiasSummary {
    cases_per_input_bit: usize,
    changed_counts: [[u32; BLOCK_BITS]; BLOCK_BITS],
}

impl PositionBiasSummary {
    fn new() -> Self {
        Self {
            cases_per_input_bit: 0,
            changed_counts: [[0; BLOCK_BITS]; BLOCK_BITS],
        }
    }

    fn record_difference(&mut self, input_position: usize, mut difference: u128) {
        assert!(input_position < BLOCK_BITS);

        while difference != 0 {
            let output_position = BLOCK_BITS - 1 - difference.trailing_zeros() as usize;
            self.changed_counts[input_position][output_position] += 1;
            difference &= difference - 1;
        }
    }

    fn merge(&mut self, other: &Self) {
        self.cases_per_input_bit += other.cases_per_input_bit;

        for input_position in 0..BLOCK_BITS {
            for output_position in 0..BLOCK_BITS {
                self.changed_counts[input_position][output_position] +=
                    other.changed_counts[input_position][output_position];
            }
        }
    }

    fn print(&self) {
        assert!(self.cases_per_input_bit > 0);

        let mut min = PositionBiasExtreme::new_high();
        let mut max = PositionBiasExtreme::new_low();
        let mut max_abs = PositionBiasExtreme::new_low();
        let mut percent_sum = 0.0;
        let mut square_bias_sum = 0.0;
        let tolerances = [0.10, 0.25, 0.50, 1.00];
        let mut within_tolerance = [0; 4];
        let matrix_entries = BLOCK_BITS * BLOCK_BITS;

        for input_position in 0..BLOCK_BITS {
            for output_position in 0..BLOCK_BITS {
                let count = self.changed_counts[input_position][output_position] as usize;
                let percent = count as f64 * 100.0 / self.cases_per_input_bit as f64;
                let bias = percent - 50.0;
                let abs_bias = bias.abs();
                let current = PositionBiasExtreme {
                    input_position,
                    output_position,
                    count,
                    percent,
                    bias,
                };

                if percent < min.percent {
                    min = current;
                }

                if percent > max.percent {
                    max = current;
                }

                if abs_bias > max_abs.bias.abs() {
                    max_abs = current;
                }

                percent_sum += percent;
                square_bias_sum += bias * bias;

                for (index, tolerance) in tolerances.iter().enumerate() {
                    if abs_bias <= *tolerance {
                        within_tolerance[index] += 1;
                    }
                }
            }
        }

        let average_percent = percent_sum / matrix_entries as f64;
        let rms_bias = (square_bias_sum / matrix_entries as f64).sqrt();
        let expected_standard_error_percent =
            (0.5_f64 * 0.5 / self.cases_per_input_bit as f64).sqrt() * 100.0;

        println!("position_bias matrix_entries={matrix_entries}");
        println!("position_bias expected_percent=50.0000%");
        println!("position_bias average_percent={average_percent:.4}%");
        println!("position_bias rms_bias={rms_bias:.4}%");
        println!("position_bias expected_standard_error={expected_standard_error_percent:.4}%");
        println!(
            "position_bias min input={} output={} count={} percent={:.4}% bias={:.4}%",
            min.input_position, min.output_position, min.count, min.percent, min.bias
        );
        println!(
            "position_bias max input={} output={} count={} percent={:.4}% bias={:.4}%",
            max.input_position, max.output_position, max.count, max.percent, max.bias
        );
        println!(
            "position_bias max_abs input={} output={} count={} percent={:.4}% bias={:.4}%",
            max_abs.input_position,
            max_abs.output_position,
            max_abs.count,
            max_abs.percent,
            max_abs.bias
        );

        for (tolerance, count) in tolerances.iter().zip(within_tolerance) {
            let percent = count as f64 * 100.0 / matrix_entries as f64;
            println!(
                "position_bias within_abs_bias<=+-{tolerance:.2}% pairs={count} percent={percent:.4}%"
            );
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct PositionBiasExtreme {
    input_position: usize,
    output_position: usize,
    count: usize,
    percent: f64,
    bias: f64,
}

impl PositionBiasExtreme {
    fn new_low() -> Self {
        Self {
            input_position: 0,
            output_position: 0,
            count: 0,
            percent: f64::NEG_INFINITY,
            bias: 0.0,
        }
    }

    fn new_high() -> Self {
        Self {
            input_position: 0,
            output_position: 0,
            count: 0,
            percent: f64::INFINITY,
            bias: 0.0,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
struct AvalancheSummary {
    cases: usize,
    min_changed_bits: usize,
    max_changed_bits: usize,
    changed_bits_sum: usize,
    changed_bits_square_sum: usize,
    histogram: [usize; BLOCK_BITS + 1],
    min_plaintext_average: f64,
    max_plaintext_average: f64,
    plaintext_average_sum: f64,
    plaintext_average_cases: usize,
}

impl AvalancheSummary {
    fn new() -> Self {
        Self {
            cases: 0,
            min_changed_bits: BLOCK_BITS,
            max_changed_bits: 0,
            changed_bits_sum: 0,
            changed_bits_square_sum: 0,
            histogram: [0; BLOCK_BITS + 1],
            min_plaintext_average: f64::INFINITY,
            max_plaintext_average: f64::NEG_INFINITY,
            plaintext_average_sum: 0.0,
            plaintext_average_cases: 0,
        }
    }

    fn record(&mut self, changed_bits: usize) {
        assert!(changed_bits <= BLOCK_BITS);

        self.cases += 1;
        self.min_changed_bits = self.min_changed_bits.min(changed_bits);
        self.max_changed_bits = self.max_changed_bits.max(changed_bits);
        self.changed_bits_sum += changed_bits;
        self.changed_bits_square_sum += changed_bits * changed_bits;
        self.histogram[changed_bits] += 1;
    }

    fn record_plaintext_average(&mut self, average: f64) {
        self.min_plaintext_average = self.min_plaintext_average.min(average);
        self.max_plaintext_average = self.max_plaintext_average.max(average);
        self.plaintext_average_sum += average;
        self.plaintext_average_cases += 1;
    }

    fn merge(&mut self, other: &Self) {
        if other.cases == 0 {
            return;
        }

        self.cases += other.cases;
        self.min_changed_bits = self.min_changed_bits.min(other.min_changed_bits);
        self.max_changed_bits = self.max_changed_bits.max(other.max_changed_bits);
        self.changed_bits_sum += other.changed_bits_sum;
        self.changed_bits_square_sum += other.changed_bits_square_sum;
        self.min_plaintext_average = self.min_plaintext_average.min(other.min_plaintext_average);
        self.max_plaintext_average = self.max_plaintext_average.max(other.max_plaintext_average);
        self.plaintext_average_sum += other.plaintext_average_sum;
        self.plaintext_average_cases += other.plaintext_average_cases;

        for (target, source) in self.histogram.iter_mut().zip(other.histogram) {
            *target += source;
        }
    }

    fn average_changed_bits(&self) -> f64 {
        self.changed_bits_sum as f64 / self.cases as f64
    }

    fn standard_deviation(&self) -> f64 {
        let average = self.average_changed_bits();
        let square_average = self.changed_bits_square_sum as f64 / self.cases as f64;

        (square_average - average * average).sqrt()
    }

    fn average_plaintext_average(&self) -> f64 {
        self.plaintext_average_sum / self.plaintext_average_cases as f64
    }

    fn central_range_cases(&self, radius: usize) -> usize {
        let start = AVALANCHE_EXPECTED_CHANGED_BITS - radius;
        let end = AVALANCHE_EXPECTED_CHANGED_BITS + radius;

        self.histogram[start..=end].iter().sum()
    }

    fn central_range_percent(&self, radius: usize) -> f64 {
        self.central_range_cases(radius) as f64 * 100.0 / self.cases as f64
    }

    fn print(&self) {
        assert!(self.cases > 0);
        assert!(self.plaintext_average_cases > 0);

        println!(
            "summary min_changed_bits={} max_changed_bits={} average_changed_bits={:.2} stddev_changed_bits={:.2}",
            self.min_changed_bits,
            self.max_changed_bits,
            self.average_changed_bits(),
            self.standard_deviation()
        );
        println!(
            "per_plaintext_average min={:.2} max={:.2} average={:.2}",
            self.min_plaintext_average,
            self.max_plaintext_average,
            self.average_plaintext_average()
        );
        for radius in AVALANCHE_CENTRAL_RANGE_RADII {
            let start = AVALANCHE_EXPECTED_CHANGED_BITS - radius;
            let end = AVALANCHE_EXPECTED_CHANGED_BITS + radius;

            println!(
                "central_range radius=+-{radius:02} changed_bits={start}..={end} cases={} percent={:.4}%",
                self.central_range_cases(radius),
                self.central_range_percent(radius)
            );
        }
        println!(
            "histogram changed_bits=count: {}",
            format_histogram(&self.histogram)
        );
    }
}

fn print_avalanche_summary(records: &[AvalancheRecord]) {
    let (min_changed, max_changed, average_changed) = avalanche_summary_values(records);

    println!(
        "summary cases={} min_changed_bits={min_changed} max_changed_bits={max_changed} average_changed_bits={average_changed:.2}",
        records.len()
    );
}

fn print_avalanche_output_position_summary(
    output_position_counts: &[usize; BLOCK_BITS],
    cases: usize,
) {
    let summary = avalanche_output_position_summary_values(output_position_counts, cases);

    println!(
        "output_position_summary cases={cases} min_position={min_position} min_count={min_count} min_percent={:.4}% max_position={max_position} max_count={max_count} max_percent={:.4}% average_count={average_count:.2}",
        summary.min_percent,
        summary.max_percent,
        min_position = summary.min_position,
        min_count = summary.min_count,
        max_position = summary.max_position,
        max_count = summary.max_count,
        average_count = summary.average_count
    );
    println!(
        "output_position_counts position=count: {}",
        format_position_counts(output_position_counts)
    );
}

struct OutputPositionSummary {
    min_position: usize,
    min_count: usize,
    min_percent: f64,
    max_position: usize,
    max_count: usize,
    max_percent: f64,
    average_count: f64,
}

fn avalanche_output_position_summary_values(
    output_position_counts: &[usize; BLOCK_BITS],
    cases: usize,
) -> OutputPositionSummary {
    let (min_position, min_count) = output_position_counts
        .iter()
        .enumerate()
        .min_by_key(|(_, count)| *count)
        .expect("output-position summary requires at least one counter");
    let (max_position, max_count) = output_position_counts
        .iter()
        .enumerate()
        .max_by_key(|(_, count)| *count)
        .expect("output-position summary requires at least one counter");
    let average_count =
        output_position_counts.iter().sum::<usize>() as f64 / output_position_counts.len() as f64;

    OutputPositionSummary {
        min_position,
        min_count: *min_count,
        min_percent: *min_count as f64 * 100.0 / cases as f64,
        max_position,
        max_count: *max_count,
        max_percent: *max_count as f64 * 100.0 / cases as f64,
        average_count,
    }
}

fn avalanche_output_position_counts(records: &[AvalancheRecord]) -> [usize; BLOCK_BITS] {
    let mut counts = [0; BLOCK_BITS];

    for record in records {
        for position in &record.changed_positions {
            counts[*position] += 1;
        }
    }

    counts
}

fn record_output_position_counts(counts: &mut [usize; BLOCK_BITS], mut difference: u128) {
    while difference != 0 {
        let output_position = BLOCK_BITS - 1 - difference.trailing_zeros() as usize;
        counts[output_position] += 1;
        difference &= difference - 1;
    }
}

fn avalanche_summary_values(records: &[AvalancheRecord]) -> (usize, usize, f64) {
    let min_changed = records
        .iter()
        .map(|record| record.changed_bits)
        .min()
        .expect("avalanche summary requires at least one record");
    let max_changed = records
        .iter()
        .map(|record| record.changed_bits)
        .max()
        .expect("avalanche summary requires at least one record");
    let average_changed = records
        .iter()
        .map(|record| record.changed_bits)
        .sum::<usize>() as f64
        / records.len() as f64;

    (min_changed, max_changed, average_changed)
}

fn analyze_phase1_block(
    input_kind: &'static str,
    input_position: usize,
    plaintext: [u8; BLOCK_BYTES],
    subkeys: &[u16; IDEA_SUBKEYS],
) -> DiffusionRecord {
    let ciphertext = encrypt_phase1_with_neutral_subkeys(plaintext, subkeys);
    let one_positions = bit_positions_with_value(ciphertext, true);
    let zero_positions = bit_positions_with_value(ciphertext, false);

    DiffusionRecord {
        input_kind,
        input_position,
        ones: one_positions.len(),
        zeros: zero_positions.len(),
        one_positions,
        zero_positions,
    }
}

fn analyze_phase1_block_with_instance_subkeys(
    input_kind: &'static str,
    input_position: usize,
    plaintext: [u8; BLOCK_BYTES],
    instance_subkeys: &[[u16; IDEA_SUBKEYS]; IDEA_INSTANCES],
) -> DiffusionRecord {
    let ciphertext = encrypt_phase1_with_instance_subkeys(plaintext, instance_subkeys);
    let one_positions = bit_positions_with_value(ciphertext, true);
    let zero_positions = bit_positions_with_value(ciphertext, false);

    DiffusionRecord {
        input_kind,
        input_position,
        ones: one_positions.len(),
        zeros: zero_positions.len(),
        one_positions,
        zero_positions,
    }
}

fn encrypt_phase1_with_neutral_subkeys(
    plaintext: [u8; BLOCK_BYTES],
    subkeys: &[u16; IDEA_SUBKEYS],
) -> [u8; BLOCK_BYTES] {
    let (mut a, mut b, mut c, mut d) = split_128_bit_block(plaintext);

    (a, b) = cipher_pair((a, b), subkeys);
    (c, d) = cipher_pair((c, d), subkeys);
    (a, c) = cipher_pair((a, c), subkeys);
    (b, d) = cipher_pair((b, d), subkeys);
    (a, d) = cipher_pair((a, d), subkeys);
    (b, c) = cipher_pair((b, c), subkeys);

    join_128_bit_block(a, b, c, d)
}

fn encrypt_phase1_with_instance_subkeys(
    plaintext: [u8; BLOCK_BYTES],
    instance_subkeys: &[[u16; IDEA_SUBKEYS]; IDEA_INSTANCES],
) -> [u8; BLOCK_BYTES] {
    let (mut a, mut b, mut c, mut d) = split_128_bit_block(plaintext);

    (a, b) = cipher_pair((a, b), &instance_subkeys[0]);
    (c, d) = cipher_pair((c, d), &instance_subkeys[1]);
    (a, c) = cipher_pair((a, c), &instance_subkeys[2]);
    (b, d) = cipher_pair((b, d), &instance_subkeys[3]);
    (a, d) = cipher_pair((a, d), &instance_subkeys[4]);
    (b, c) = cipher_pair((b, c), &instance_subkeys[5]);

    join_128_bit_block(a, b, c, d)
}

fn encrypt_phase1_with_instance_subkeys_round_limit(
    plaintext: [u8; BLOCK_BYTES],
    instance_subkeys: &[[u16; IDEA_SUBKEYS]; IDEA_INSTANCES],
    idea_rounds: usize,
) -> [u8; BLOCK_BYTES] {
    let (mut a, mut b, mut c, mut d) = split_128_bit_block(plaintext);

    (a, b) = cipher_pair_round_limit((a, b), &instance_subkeys[0], idea_rounds);
    (c, d) = cipher_pair_round_limit((c, d), &instance_subkeys[1], idea_rounds);
    (a, c) = cipher_pair_round_limit((a, c), &instance_subkeys[2], idea_rounds);
    (b, d) = cipher_pair_round_limit((b, d), &instance_subkeys[3], idea_rounds);
    (a, d) = cipher_pair_round_limit((a, d), &instance_subkeys[4], idea_rounds);
    (b, c) = cipher_pair_round_limit((b, c), &instance_subkeys[5], idea_rounds);

    join_128_bit_block(a, b, c, d)
}

fn encrypt_phase1_with_instance_subkeys_control(
    plaintext: [u8; BLOCK_BYTES],
    instance_subkeys: &[[u16; IDEA_SUBKEYS]; IDEA_INSTANCES],
    round_control: Phase1IdeaRoundControl,
) -> [u8; BLOCK_BYTES] {
    let (mut a, mut b, mut c, mut d) = split_128_bit_block(plaintext);

    (a, b) =
        cipher_pair_with_round_control((a, b), &instance_subkeys[0], round_control.instances[0]);
    (c, d) =
        cipher_pair_with_round_control((c, d), &instance_subkeys[1], round_control.instances[1]);
    (a, c) =
        cipher_pair_with_round_control((a, c), &instance_subkeys[2], round_control.instances[2]);
    (b, d) =
        cipher_pair_with_round_control((b, d), &instance_subkeys[3], round_control.instances[3]);
    (a, d) =
        cipher_pair_with_round_control((a, d), &instance_subkeys[4], round_control.instances[4]);
    (b, c) =
        cipher_pair_with_round_control((b, c), &instance_subkeys[5], round_control.instances[5]);

    join_128_bit_block(a, b, c, d)
}

fn encrypt_phase1_and_phase2_with_instance_subkeys(
    plaintext: [u8; BLOCK_BYTES],
    instance_subkeys: &[[u16; IDEA_SUBKEYS]; IDEA_INSTANCES],
) -> [u8; BLOCK_BYTES] {
    let phase1 = encrypt_phase1_with_instance_subkeys(plaintext, instance_subkeys);
    encrypt_phase2_with_instance_subkeys(phase1, instance_subkeys)
}

fn encrypt_phase2_with_instance_subkeys(
    plaintext: [u8; BLOCK_BYTES],
    instance_subkeys: &[[u16; IDEA_SUBKEYS]; IDEA_INSTANCES],
) -> [u8; BLOCK_BYTES] {
    let (a, b, c, d) = split_128_bit_block(plaintext);
    let mut ab = join_pair(a, b);
    let mut cd = join_pair(c, d);

    for cycle in 0..3 {
        let first_idea = 6 + cycle * 2;
        let second_idea = first_idea + 1;
        let e = cipher_pair_u64(ab ^ cd, &instance_subkeys[first_idea]);
        let f = cipher_pair_u64(cd ^ e, &instance_subkeys[second_idea]);
        ab = f;
        cd = e;
    }

    ((u128::from(ab) << 64) | u128::from(cd)).to_be_bytes()
}

fn encrypt_phase2_with_instance_subkeys_round_limit(
    plaintext: [u8; BLOCK_BYTES],
    instance_subkeys: &[[u16; IDEA_SUBKEYS]; IDEA_INSTANCES],
    idea_rounds: usize,
) -> [u8; BLOCK_BYTES] {
    let (a, b, c, d) = split_128_bit_block(plaintext);
    let mut ab = join_pair(a, b);
    let mut cd = join_pair(c, d);

    for cycle in 0..3 {
        let first_idea = 6 + cycle * 2;
        let second_idea = first_idea + 1;
        let e = cipher_pair_u64_round_limit(ab ^ cd, &instance_subkeys[first_idea], idea_rounds);
        let f = cipher_pair_u64_round_limit(cd ^ e, &instance_subkeys[second_idea], idea_rounds);
        ab = f;
        cd = e;
    }

    ((u128::from(ab) << 64) | u128::from(cd)).to_be_bytes()
}

fn encrypt_phase2_with_instance_subkeys_control(
    plaintext: [u8; BLOCK_BYTES],
    instance_subkeys: &[[u16; IDEA_SUBKEYS]; IDEA_INSTANCES],
    round_control: Phase1IdeaRoundControl,
) -> [u8; BLOCK_BYTES] {
    let (a, b, c, d) = split_128_bit_block(plaintext);
    let mut ab = join_pair(a, b);
    let mut cd = join_pair(c, d);

    for cycle in 0..3 {
        let first_idea = 6 + cycle * 2;
        let second_idea = first_idea + 1;
        let first_control = round_control.instances[cycle * 2];
        let second_control = round_control.instances[cycle * 2 + 1];
        let e = cipher_pair_u64_with_round_control(
            ab ^ cd,
            &instance_subkeys[first_idea],
            first_control,
        );
        let f = cipher_pair_u64_with_round_control(
            cd ^ e,
            &instance_subkeys[second_idea],
            second_control,
        );
        ab = f;
        cd = e;
    }

    ((u128::from(ab) << 64) | u128::from(cd)).to_be_bytes()
}

fn derive_idea128_128_bit_instance_subkeys(
    user_key: &[u8; BLOCK_BYTES],
    message_nonce: &[u8; IDEA128_MESSAGE_NONCE_BYTES],
) -> [[u16; IDEA_SUBKEYS]; IDEA_INSTANCES] {
    let mut hkdf_input = Vec::with_capacity(user_key.len() + message_nonce.len());
    hkdf_input.extend_from_slice(user_key);
    hkdf_input.extend_from_slice(message_nonce);

    let salt = sha3_256_from_hex_digits(PI_128_HEX_DIGIT_WINDOW);
    let hkdf = Hkdf::<Sha512>::new(Some(&salt), &hkdf_input);

    let mut info = [0; HKDF_INFO_BYTES];
    info[..HKDF_DIGEST_BYTES]
        .copy_from_slice(&sha3_256_from_hex_digits(EULER_128_HEX_DIGIT_WINDOW));
    info[HKDF_DIGEST_BYTES..].copy_from_slice(&128u16.to_be_bytes());

    let mut shake_seed = [0; 64];
    hkdf.expand(&info, &mut shake_seed)
        .expect("HKDF-SHA-512 expansion for 128-bit IDEA-128 key should not fail");

    let mut shake = Shake256::default();
    DigestUpdate::update(&mut shake, &shake_seed);

    let mut derived = [0; DERIVED_BYTES];
    shake.finalize_xof().read(&mut derived);

    let mut instance_subkeys = [[0; IDEA_SUBKEYS]; IDEA_INSTANCES];
    for (subkeys, bytes) in instance_subkeys
        .iter_mut()
        .zip(derived[..IDEA_INSTANCES * IDEA_SUBKEY_BYTES].chunks_exact(IDEA_SUBKEY_BYTES))
    {
        *subkeys = bytes_to_subkeys(bytes);
    }

    instance_subkeys
}

fn bytes_to_subkeys(bytes: &[u8]) -> [u16; IDEA_SUBKEYS] {
    debug_assert_eq!(bytes.len(), IDEA_SUBKEY_BYTES);
    let mut subkeys = [0; IDEA_SUBKEYS];

    for (subkey, bytes) in subkeys.iter_mut().zip(bytes.chunks_exact(2)) {
        *subkey = u16::from_be_bytes([bytes[0], bytes[1]]);
    }

    subkeys
}

fn sha3_256_from_hex_digits(hex_digits: &str) -> [u8; HKDF_DIGEST_BYTES] {
    let bytes = hex_digit_window_to_bytes(hex_digits);
    Sha3_256::digest(bytes).into()
}

fn hex_digit_window_to_bytes(hex_digits: &str) -> [u8; HEX_DIGIT_WINDOW_BYTES] {
    assert_eq!(hex_digits.len(), HEX_DIGIT_WINDOW_BYTES * 2);

    let mut bytes = [0; HEX_DIGIT_WINDOW_BYTES];
    for (index, byte) in bytes.iter_mut().enumerate() {
        let start = index * 2;
        *byte = u8::from_str_radix(&hex_digits[start..start + 2], 16)
            .expect("mathematical-constant windows must contain valid hexadecimal digits");
    }

    bytes
}

fn neutral_idea_subkeys() -> [u16; IDEA_SUBKEYS] {
    let mut subkeys = [0; IDEA_SUBKEYS];

    for round in 0..IDEA_ROUNDS {
        let offset = round * 6;
        subkeys[offset] = 1;
        subkeys[offset + 1] = 1;
        subkeys[offset + 4] = 1;
        subkeys[offset + 5] = 1;
    }

    subkeys[48] = 1;
    subkeys[49] = 1;

    subkeys
}

fn block_with_single_one(position: usize) -> [u8; BLOCK_BYTES] {
    assert!((1..=BLOCK_BITS).contains(&position));
    (1u128 << (BLOCK_BITS - position)).to_be_bytes()
}

fn block_with_single_zero(position: usize) -> [u8; BLOCK_BYTES] {
    assert!((1..=BLOCK_BITS).contains(&position));
    (!(1u128 << (BLOCK_BITS - position))).to_be_bytes()
}

fn flip_bit_zero_based(block: [u8; BLOCK_BYTES], position: usize) -> [u8; BLOCK_BYTES] {
    assert!(position < BLOCK_BITS);
    (u128::from_be_bytes(block) ^ (1u128 << (BLOCK_BITS - 1 - position))).to_be_bytes()
}

fn single_bit_delta_zero_based(position: usize) -> u128 {
    assert!(position < BLOCK_BITS);
    1u128 << (BLOCK_BITS - 1 - position)
}

fn xor_blocks(left: [u8; BLOCK_BYTES], right: [u8; BLOCK_BYTES]) -> [u8; BLOCK_BYTES] {
    (u128::from_be_bytes(left) ^ u128::from_be_bytes(right)).to_be_bytes()
}

fn changed_bit_count(left: [u8; BLOCK_BYTES], right: [u8; BLOCK_BYTES]) -> usize {
    (u128::from_be_bytes(left) ^ u128::from_be_bytes(right)).count_ones() as usize
}

fn bit_positions_with_value(block: [u8; BLOCK_BYTES], expected_one: bool) -> Vec<usize> {
    let value = u128::from_be_bytes(block);
    (1..=BLOCK_BITS)
        .filter(|position| {
            let bit_is_one = ((value >> (BLOCK_BITS - position)) & 1) == 1;
            bit_is_one == expected_one
        })
        .collect()
}

fn bit_positions_with_value_zero_based(block: [u8; BLOCK_BYTES], expected_one: bool) -> Vec<usize> {
    let value = u128::from_be_bytes(block);
    (0..BLOCK_BITS)
        .filter(|position| {
            let bit_is_one = ((value >> (BLOCK_BITS - 1 - position)) & 1) == 1;
            bit_is_one == expected_one
        })
        .collect()
}

fn format_positions(positions: &[usize]) -> String {
    let values = positions
        .iter()
        .map(usize::to_string)
        .collect::<Vec<_>>()
        .join(",");

    format!("[{values}]")
}

fn format_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join("")
}

fn format_u128_hex(value: u128) -> String {
    format!("{value:032x}")
}

fn format_histogram(histogram: &[usize; BLOCK_BITS + 1]) -> String {
    let buckets = histogram
        .iter()
        .enumerate()
        .filter(|(_, count)| **count > 0)
        .map(|(changed_bits, count)| format!("{changed_bits}={count}"))
        .collect::<Vec<_>>()
        .join(", ");

    format!("[{buckets}]")
}

fn format_position_counts(counts: &[usize; BLOCK_BITS]) -> String {
    let values = counts
        .iter()
        .enumerate()
        .map(|(position, count)| format!("{position}={count}"))
        .collect::<Vec<_>>()
        .join(", ");

    format!("[{values}]")
}

fn phase1_instance_pair_label(instance_index: usize) -> &'static str {
    match instance_index {
        0 => "A,B",
        1 => "C,D",
        2 => "A,C",
        3 => "B,D",
        4 => "A,D",
        5 => "B,C",
        _ => panic!("phase 1 IDEA instance index must be between 0 and 5"),
    }
}

fn phase2_instance_pair_label(instance_index: usize) -> &'static str {
    match instance_index {
        0 => "ciclo 1: E = AB xor CD",
        1 => "ciclo 1: F = CD xor E",
        2 => "ciclo 2: E = AB xor CD",
        3 => "ciclo 2: F = CD xor E",
        4 => "ciclo 3: E = AB xor CD",
        5 => "ciclo 3: F = CD xor E",
        _ => panic!("phase 2 IDEA instance index must be between 0 and 5"),
    }
}

fn phase1_avalanche_report_labels() -> AvalancheReportLabels<'static> {
    AvalancheReportLabels {
        single_title_pt: "IDEA-128 - Sumário configurável de avalanche da fase 1",
        single_title_en: "IDEA-128 - Configurable phase 1 avalanche summary",
        single_intro_pt: "Este relatório resume um teste parametrizável de avalanche da fase 1. Uma chave e um nonce aleatórios são sorteados, os plaintexts aleatórios são cifrados no escopo escolhido, e cada uma das 128 posições de entrada é invertida para medir quantos bits mudam na saída.",
        single_intro_en: "This report summarizes a parameterized phase 1 avalanche test. A random key and nonce are generated, random plaintexts are encrypted in the selected scope, and each of the 128 input positions is flipped to measure how many output bits change.",
        average_title_pt: "IDEA-128 - Média das execuções de avalanche da fase 1",
        average_title_en: "IDEA-128 - Average of phase 1 avalanche runs",
        average_intro_pt: "Este relatório agrega várias execuções sequenciais do mesmo teste de avalanche da fase 1. Cada execução usa uma nova chave, um novo nonce e seus próprios plaintexts aleatórios.",
        average_intro_en: "This report aggregates several sequential executions of the same phase 1 avalanche test. Each execution uses a new key, a new nonce, and its own random plaintexts.",
        control_title_pt: "Controle das instâncias IDEA da fase 1",
        control_title_en: "Phase 1 IDEA-instance control",
        control_text_pt: "A fase 1 usa seis instâncias IDEA independentes sobre pares de palavras de 32 bits. Cada valor do vetor controla uma instância: 0 elimina a instância, valores inteiros executam rodadas completas sem transformação final, valores terminados em .5 aplicam também a transformação final de chaves, e 8.5 equivale ao IDEA completo.",
        control_text_en: "Phase 1 uses six independent IDEA instances over pairs of 32-bit words. Each vector value controls one instance: 0 eliminates the instance, integer values run complete rounds without the final transform, values ending in .5 also apply the final key transform, and 8.5 is the complete IDEA instance.",
        average_control_text_pt: "A tabela mostra como as seis instâncias IDEA independentes da fase 1 foram configuradas em todas as execuções.",
        average_control_text_en: "The table shows how the six independent phase 1 IDEA instances were configured in every run.",
        plaintexts_env: PHASE1_AVALANCHE_PLAINTEXTS_ENV,
        threads_env: PHASE1_AVALANCHE_THREADS_ENV,
        repetitions_env: PHASE1_AVALANCHE_REPETITIONS_ENV,
        round_control_env: PHASE1_AVALANCHE_ROUND_CONTROL_ENV,
        instance_label: phase1_instance_pair_label,
    }
}

fn phase2_avalanche_report_labels() -> AvalancheReportLabels<'static> {
    AvalancheReportLabels {
        single_title_pt: "IDEA-128 - Sumário configurável de avalanche da fase 2",
        single_title_en: "IDEA-128 - Configurable phase 2 avalanche summary",
        single_intro_pt: "Este relatório resume um teste parametrizável de avalanche da fase 2. Uma chave e um nonce aleatórios são sorteados, os plaintexts aleatórios são cifrados diretamente pela fase 2, e cada uma das 128 posições de entrada é invertida para medir quantos bits mudam na saída.",
        single_intro_en: "This report summarizes a parameterized phase 2 avalanche test. A random key and nonce are generated, random plaintexts are encrypted directly by phase 2, and each of the 128 input positions is flipped to measure how many output bits change.",
        average_title_pt: "IDEA-128 - Média das execuções de avalanche da fase 2",
        average_title_en: "IDEA-128 - Average of phase 2 avalanche runs",
        average_intro_pt: "Este relatório agrega várias execuções sequenciais do mesmo teste de avalanche da fase 2. Cada execução usa uma nova chave, um novo nonce e seus próprios plaintexts aleatórios.",
        average_intro_en: "This report aggregates several sequential executions of the same phase 2 avalanche test. Each execution uses a new key, a new nonce, and its own random plaintexts.",
        control_title_pt: "Controle das instâncias IDEA da fase 2",
        control_title_en: "Phase 2 IDEA-instance control",
        control_text_pt: "A fase 2 usa seis instâncias IDEA independentes distribuídas em três ciclos de ponte sobre os dois meios de 64 bits do bloco. Cada valor do vetor controla uma instância: 0 elimina a instância, valores inteiros executam rodadas completas sem transformação final, valores terminados em .5 aplicam também a transformação final de chaves, e 8.5 equivale ao IDEA completo.",
        control_text_en: "Phase 2 uses six independent IDEA instances distributed across three bridge cycles over the two 64-bit halves of the block. Each vector value controls one instance: 0 eliminates the instance, integer values run complete rounds without the final transform, values ending in .5 also apply the final key transform, and 8.5 is the complete IDEA instance.",
        average_control_text_pt: "A tabela mostra como as seis instâncias IDEA independentes da fase 2 foram configuradas em todas as execuções.",
        average_control_text_en: "The table shows how the six independent phase 2 IDEA instances were configured in every run.",
        plaintexts_env: PHASE2_AVALANCHE_PLAINTEXTS_ENV,
        threads_env: PHASE2_AVALANCHE_THREADS_ENV,
        repetitions_env: PHASE2_AVALANCHE_REPETITIONS_ENV,
        round_control_env: PHASE2_AVALANCHE_ROUND_CONTROL_ENV,
        instance_label: phase2_instance_pair_label,
    }
}

fn phase1_avalanche_idea_rounds_from_env() -> usize {
    idea_rounds_from_env(PHASE1_AVALANCHE_IDEA_ROUNDS_ENV)
}

fn phase1_idea_round_control_from_env_or_default() -> Phase1IdeaRoundControl {
    let Ok(value) = env::var(PHASE1_AVALANCHE_ROUND_CONTROL_ENV) else {
        return Phase1IdeaRoundControl::full();
    };

    parse_idea_round_control_vector(&value, PHASE1_AVALANCHE_ROUND_CONTROL_ENV)
}

fn phase2_idea_round_control_from_env_or_default() -> Phase1IdeaRoundControl {
    let Ok(value) = env::var(PHASE2_AVALANCHE_ROUND_CONTROL_ENV) else {
        return Phase1IdeaRoundControl::full();
    };

    parse_idea_round_control_vector(&value, PHASE2_AVALANCHE_ROUND_CONTROL_ENV)
}

fn parse_idea_round_control_vector(value: &str, env_name: &str) -> Phase1IdeaRoundControl {
    let trimmed = value.trim();
    let unwrapped = trimmed
        .strip_prefix('[')
        .and_then(|without_prefix| without_prefix.strip_suffix(']'))
        .unwrap_or(trimmed);
    let controls = unwrapped
        .split(',')
        .map(|part| parse_idea_round_control(part.trim()))
        .collect::<Vec<_>>();

    assert_eq!(
        controls.len(),
        PHASE1_IDEA_INSTANCES,
        "{env_name} must contain exactly {PHASE1_IDEA_INSTANCES} numbers"
    );

    Phase1IdeaRoundControl {
        instances: controls
            .try_into()
            .expect("validated phase 1 IDEA control vector length"),
    }
}

fn parse_idea_round_control(value: &str) -> IdeaRoundControl {
    assert!(!value.is_empty(), "empty IDEA round-control value");

    let parsed = value
        .parse::<f64>()
        .unwrap_or_else(|_| panic!("IDEA round-control value '{value}' must be a number"));

    assert!(
        parsed.is_finite(),
        "IDEA round-control value '{value}' must be finite"
    );
    assert!(
        (0.0..=8.5).contains(&parsed),
        "IDEA round-control value '{value}' must be between 0 and 8.5"
    );

    let half_steps = (parsed * 2.0).round();
    assert!(
        (parsed * 2.0 - half_steps).abs() < f64::EPSILON,
        "IDEA round-control value '{value}' must use increments of 0.5"
    );

    IdeaRoundControl {
        half_steps: half_steps as u8,
    }
}

fn idea_rounds_from_env(name: &str) -> usize {
    let Ok(value) = env::var(name) else {
        return 0;
    };

    let rounds = value
        .parse::<usize>()
        .unwrap_or_else(|_| panic!("{name} must be an integer from 0 to 8"));

    assert!(rounds <= IDEA_ROUNDS, "{name} must be between 0 and 8");

    rounds
}

fn positive_usize_from_env_or_default(name: &str, default: usize) -> usize {
    let Ok(value) = env::var(name) else {
        return default;
    };

    let parsed = value
        .parse::<usize>()
        .unwrap_or_else(|_| panic!("{name} must be a positive integer"));

    assert!(parsed > 0, "{name} must be greater than zero");

    parsed
}

fn phase1_avalanche_repetitions_from_env_or_default() -> usize {
    bounded_positive_usize_from_env_or_default(PHASE1_AVALANCHE_REPETITIONS_ENV, 1, 999)
}

fn phase2_avalanche_repetitions_from_env_or_default() -> usize {
    bounded_positive_usize_from_env_or_default(PHASE2_AVALANCHE_REPETITIONS_ENV, 1, 999)
}

fn bounded_positive_usize_from_env_or_default(name: &str, default: usize, max: usize) -> usize {
    let parsed = positive_usize_from_env_or_default(name, default);

    assert!(parsed <= max, "{name} must be between 1 and {max}");

    parsed
}

fn key_schedule_comparison_mode_from_env() -> KeyScheduleComparisonMode {
    let Ok(value) = env::var(KEY_SCHEDULE_PREFIX_ALL_PAIRS_ENV) else {
        return KeyScheduleComparisonMode::Baseline;
    };

    match value.trim().to_ascii_lowercase().as_str() {
        "" | "0" | "false" | "no" | "nao" | "não" | "off" => KeyScheduleComparisonMode::Baseline,
        "1" | "true" | "yes" | "sim" | "on" => KeyScheduleComparisonMode::AllPairs,
        _ => panic!(
            "{KEY_SCHEDULE_PREFIX_ALL_PAIRS_ENV} must be one of: 0, 1, false, true, no, yes, nao, sim, off, on"
        ),
    }
}

fn numbered_html_report_path(path: &str, index: usize) -> String {
    assert!(
        (1..=999).contains(&index),
        "HTML report index must be between 1 and 999"
    );

    if let Some(stem) = path.strip_suffix(".html") {
        format!("{stem}_{index:03}.html")
    } else {
        format!("{path}_{index:03}")
    }
}

fn format_idea_round_limit(idea_rounds: usize) -> String {
    if idea_rounds == 0 {
        "0 = IDEA completo por instancia (8 rodadas + transformacao final, 8,5 rodadas)".to_string()
    } else {
        format!("{idea_rounds} rodada(s) completa(s) por instancia, sem transformacao final")
    }
}

fn split_128_bit_block(block: [u8; BLOCK_BYTES]) -> (u32, u32, u32, u32) {
    (
        u32::from_be_bytes(block[0..4].try_into().expect("fixed-size slice")),
        u32::from_be_bytes(block[4..8].try_into().expect("fixed-size slice")),
        u32::from_be_bytes(block[8..12].try_into().expect("fixed-size slice")),
        u32::from_be_bytes(block[12..16].try_into().expect("fixed-size slice")),
    )
}

fn join_128_bit_block(a: u32, b: u32, c: u32, d: u32) -> [u8; BLOCK_BYTES] {
    let mut block = [0; BLOCK_BYTES];
    block[0..4].copy_from_slice(&a.to_be_bytes());
    block[4..8].copy_from_slice(&b.to_be_bytes());
    block[8..12].copy_from_slice(&c.to_be_bytes());
    block[12..16].copy_from_slice(&d.to_be_bytes());
    block
}

fn join_pair(left: u32, right: u32) -> u64 {
    (u64::from(left) << 32) | u64::from(right)
}

fn split_pair(pair: u64) -> (u32, u32) {
    ((pair >> 32) as u32, pair as u32)
}

fn cipher_pair_u64(block: u64, subkeys: &[u16; IDEA_SUBKEYS]) -> u64 {
    let (left, right) = cipher_pair(split_pair(block), subkeys);
    join_pair(left, right)
}

fn cipher_pair_u64_round_limit(
    block: u64,
    subkeys: &[u16; IDEA_SUBKEYS],
    idea_rounds: usize,
) -> u64 {
    let (left, right) = cipher_pair_round_limit(split_pair(block), subkeys, idea_rounds);
    join_pair(left, right)
}

fn cipher_pair_u64_with_round_control(
    block: u64,
    subkeys: &[u16; IDEA_SUBKEYS],
    round_control: IdeaRoundControl,
) -> u64 {
    let (left, right) = cipher_pair_with_round_control(split_pair(block), subkeys, round_control);
    join_pair(left, right)
}

fn cipher_pair(pair: (u32, u32), subkeys: &[u16; IDEA_SUBKEYS]) -> (u32, u32) {
    let mut x1 = (pair.0 >> 16) as u16;
    let mut x2 = pair.0 as u16;
    let mut x3 = (pair.1 >> 16) as u16;
    let mut x4 = pair.1 as u16;

    for offset in (0..48).step_by(6) {
        idea_round(&mut x1, &mut x2, &mut x3, &mut x4, subkeys, offset);
    }

    idea_final_transform(x1, x2, x3, x4, subkeys)
}

fn cipher_pair_round_limit(
    pair: (u32, u32),
    subkeys: &[u16; IDEA_SUBKEYS],
    idea_rounds: usize,
) -> (u32, u32) {
    assert!(idea_rounds <= IDEA_ROUNDS);

    if idea_rounds == 0 {
        return cipher_pair(pair, subkeys);
    }

    let mut x1 = (pair.0 >> 16) as u16;
    let mut x2 = pair.0 as u16;
    let mut x3 = (pair.1 >> 16) as u16;
    let mut x4 = pair.1 as u16;

    for round in 0..idea_rounds {
        idea_round(&mut x1, &mut x2, &mut x3, &mut x4, subkeys, round * 6);
    }

    (
        (u32::from(x1) << 16) | u32::from(x2),
        (u32::from(x3) << 16) | u32::from(x4),
    )
}

fn cipher_pair_with_round_control(
    pair: (u32, u32),
    subkeys: &[u16; IDEA_SUBKEYS],
    round_control: IdeaRoundControl,
) -> (u32, u32) {
    if round_control.is_disabled() {
        return pair;
    }

    let mut x1 = (pair.0 >> 16) as u16;
    let mut x2 = pair.0 as u16;
    let mut x3 = (pair.1 >> 16) as u16;
    let mut x4 = pair.1 as u16;

    for round in 0..round_control.complete_rounds() {
        idea_round(&mut x1, &mut x2, &mut x3, &mut x4, subkeys, round * 6);
    }

    if round_control.applies_final_transform() {
        return idea_final_transform(x1, x2, x3, x4, subkeys);
    }

    (
        (u32::from(x1) << 16) | u32::from(x2),
        (u32::from(x3) << 16) | u32::from(x4),
    )
}

fn idea_final_transform(
    x1: u16,
    x2: u16,
    x3: u16,
    x4: u16,
    subkeys: &[u16; IDEA_SUBKEYS],
) -> (u32, u32) {
    let y1 = mul(x1, subkeys[48]);
    let y2 = mul(x2, subkeys[49]);
    let y3 = add(x3, subkeys[50]);
    let y4 = add(x4, subkeys[51]);

    (
        (u32::from(y1) << 16) | u32::from(y2),
        (u32::from(y3) << 16) | u32::from(y4),
    )
}

fn idea_round(
    x1: &mut u16,
    x2: &mut u16,
    x3: &mut u16,
    x4: &mut u16,
    subkeys: &[u16; IDEA_SUBKEYS],
    offset: usize,
) {
    let y1 = mul(*x1, subkeys[offset]);
    let y2 = mul(*x2, subkeys[offset + 1]);
    let y3 = add(*x3, subkeys[offset + 2]);
    let y4 = add(*x4, subkeys[offset + 3]);
    let kk = mul(subkeys[offset + 4], y1 ^ y3);
    let t1 = mul(subkeys[offset + 5], add(kk, y2 ^ y4));
    let t2 = add(kk, t1);

    *x1 = y3 ^ t1;
    *x2 = y4 ^ t2;
    *x3 = y1 ^ t1;
    *x4 = y2 ^ t2;
}

#[inline(always)]
fn add(left: u16, right: u16) -> u16 {
    left.wrapping_add(right)
}

#[inline(always)]
fn mul(left: u16, right: u16) -> u16 {
    if left == 0 {
        return (MODULO - i32::from(right)) as u16;
    }

    if right == 0 {
        return (MODULO - i32::from(left)) as u16;
    }

    let product = u32::from(left) * u32::from(right);
    let low = (product & 0xffff) as i32;
    let high = (product >> WORD_BITS / 2) as i32;
    let mut result = low - high;

    if result <= 0 {
        result += MODULO;
    }

    result as u16
}
