from vh.nodes.prove import victim_runs

LAUNCH = {"argv": ["/target/x", "-K", "c"]}


def ran(*extra):
    return [{"launch_used": {"argv": [*LAUNCH["argv"], *extra]}}] * 2


def test_the_victim_runs_the_target():
    assert victim_runs({"local": {"start": "meanwhile"}}, "local", LAUNCH, [])
    assert victim_runs({"story": "s"}, "argv", LAUNCH, ran())


def test_the_attacker_has_a_hand_in_it():
    assert not victim_runs({"story": "s"}, "argv", LAUNCH, ran("file:///etc/x"))
    assert not victim_runs({"story": "s"}, "tcp", LAUNCH, ran())
    assert not victim_runs({"local": {"start": "attacker"}}, "local", LAUNCH, ran())
    assert not victim_runs(None, "argv", LAUNCH, ran())
