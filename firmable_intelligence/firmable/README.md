# Firmable learned-rule quality patch

## Changes
- Confidence must be `> 0` and `<= 0.99`; technology normalized names must be lowercase kebab-case.
- Canonical condition fingerprints detect equivalent condition sets. Same conditions + same result are duplicates; same conditions + different results are conflicts.
- New Gemma proposals always remain `pending_validation`; discovery never activates them.
- Validation dataset version hashes example IDs, labels, label source, and observation content.
- Revalidation is read-only by default. `--apply` is required to promote passing pending rules. Invalid pending rules are reported but not disabled or rewritten.
- Shodan TLS values with a leading `-` are ignored as disabled/not-supported markers; only positively advertised weak versions trigger TLS risk discovery.
- Validation-example import still requires an independent `label_source`; it does not generate labels.

## Safety
No existing pending rule is deleted, rewritten, or automatically disabled by the audit. No database migration is required. `--apply` only promotes pending rules that pass the configured thresholds.

## Install
Stop the API and discovery worker. From your project root, back up the existing files:

```bash
cp firmable_intelligence/firmable/learned_rules.py firmable_intelligence/firmable/learned_rules.py.bak
cp firmable_intelligence/firmable/prompts/learned_rule_system.txt firmable_intelligence/firmable/prompts/learned_rule_system.txt.bak
cp firmable_intelligence/firmable/scripts/revalidate_pending_rules.py firmable_intelligence/firmable/scripts/revalidate_pending_rules.py.bak
cp firmable_intelligence/firmable/scripts/seed_rule_validation_examples.py firmable_intelligence/firmable/scripts/seed_rule_validation_examples.py.bak
```

Copy this ZIP's `firmable_intelligence/firmable/` directory over the matching directory in your checkout.

## Verify
From the project root:

```bash
python3.11 -m py_compile \
  firmable_intelligence/firmable/learned_rules.py \
  firmable_intelligence/firmable/scripts/revalidate_pending_rules.py \
  firmable_intelligence/firmable/scripts/seed_rule_validation_examples.py

PYTHONPATH=firmable_intelligence python3.11 -m unittest \
  firmable_intelligence.firmable.tests.test_learned_rule_quality -v
```

If your import layout differs, run from the `firmable_intelligence` directory with `PYTHONPATH=.`.

## Read-only audit (default)
Replace the database name if your application uses a different one:

```bash
python3.11 -m firmable_intelligence.firmable.scripts.revalidate_pending_rules \
  --database firmable_intelligence
```

## Explicit activation
Only after reviewing the dry-run report:

```bash
python3.11 -m firmable_intelligence.firmable.scripts.revalidate_pending_rules \
  --database firmable_intelligence --apply
```

Only passing pending rules are promoted. Others remain pending. Invalid pending rules are skipped and left untouched.

## Rollback
Stop the API and worker, then restore the four `.bak` files to their original names. The tests and README can be removed independently.
