import sys

from sherlock_project import sherlock

jobs = int(sys.argv.pop(1))
original_init = sherlock.SherlockFuturesSession.__init__


def benchmark_init(self, *, max_workers, **kwargs):
    original_init(self, max_workers=jobs, **kwargs)


sherlock.SherlockFuturesSession.__init__ = benchmark_init
sherlock.main()
