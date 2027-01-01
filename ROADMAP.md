# Roadmap

Work top to bottom. Each milestone has a "done when" you can check yourself.
Commit after each rule or function, so your history shows how you built it.

## 1. Detection rules
Write OS-02 to OS-09 in `src/ownersignal/rules.py`. Start with OS-05, the
simplest. Leave OS-07 for last, the trickiest.
- Check: `pytest tests/test_m1_rules.py`
- Done when: no `x` or `F`, and `evaluate` shows 9/10 with 0 false alarms.
- Be able to answer: why does a failed `StopLogging` call not match, and should
  it raise a quieter alert instead?

## 2. Memory
Write three methods in `store.py`, then `brute_force` in `rules.py`.
- Check: `pytest tests/test_m2_store.py`
- Done when: all pass, and `evaluate` shows 10/10.
- Be able to answer: what happens when EventBridge delivers an event twice?

## 3. Scoring and response
Write `scoring.py`, `respond.py` and `pipeline.py`, in that order.
- Check: `pytest` (everything)
- Done when: 56 pass. Then change one scoring weight and defend it.
- Be able to answer: why does an unknown asset score 20 and not 0?

## 4. Live Wazuh
Follow `wazuh/README.md` and write the other nine rules in XML.
- Done when: every attack scenario raises its OwnerSignal rule in the dashboard.
- Be able to answer: why keep Wazuh if Lambda already detects these?

## 5. Deploy to AWS
Before anything else, set an AWS Budgets alert and use a sandbox account.
1. Write `src/ownersignal/handler.py`: `lambda_handler(event, context)` calls
   `process`, publishes each result to SNS and logs it as JSON. Let errors
   raise, so retries and the dead-letter queue work.
2. Finish `infra/main.tf`. You also need a CloudTrail trail that logs
   management events, or EventBridge receives none of them.
3. Run `terraform plan`, read all of it, then `terraform apply`.
4. Keep the responder on plan-only at first. Add real containment for OS-07
   only, limited by IAM to security groups tagged `project=ownersignal`.
- Done when: opening port 22 on a test security group emails you an alert.
- Afterwards: `terraform destroy`.

## 6. Measure and publish
1. In the handler, log `alert_latency = now - event.time`. Trigger one safe
   scenario at least 20 times and report the median and the worst case.
2. Put the coverage table, latency numbers, a Wazuh screenshot and a
   "Limitations" section in the README.
3. Record a two-minute demo.

## Two claims to word carefully
**Under 60 seconds.** This can only apply to the EventBridge path. CloudTrail
takes about 5 minutes on average to write logs to S3, and that is what Wazuh
reads. Measure it, then state the number you got.

**90% coverage.** You wrote both the rules and the scenarios, so say "detects
9 of 10 simulated attack scenarios", not "90% of attacks".
