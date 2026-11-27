"""Import alias so the vendored test can find the vendored module.

The vendored test (test_sentinel.py) imports the Sentinel by its
original name, `sentinel_ai`. The vendored module lives at
agent/sentinel.py, so this tiny alias points the old name at the real
module object. No code is copied here, the test file is untouched, and
the sentinel module's interface is unchanged. Monkeypatching
sentinel_ai._groq_judge patches the real module, because it IS the
real module.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agent import sentinel

sys.modules[__name__] = sentinel
