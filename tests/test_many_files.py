"""A Mac gives a program that starts at login 256 open files; a call takes two."""

import subprocess
import sys

import pytest

resource = pytest.importorskip("resource")


@pytest.mark.parametrize("hard", [2000, 20000])
def test_the_limit_is_raised_as_far_as_it_may_be(hard):
    most = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
    if most != resource.RLIM_INFINITY and most < hard:
        pytest.skip("this computer allows fewer")
    code = (f"import resource as r; r.setrlimit(r.RLIMIT_NOFILE, (256, {hard}))\n"
            "from haltdog.server import more_files; more_files(); print(*r.getrlimit(r.RLIMIT_NOFILE)); more_files()")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True).stdout.split()
    assert out == [str(min(8192, hard)), str(hard)]
