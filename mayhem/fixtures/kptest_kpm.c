__attribute__((section(".kpm.info"), used)) static const char info[] =
    "name=kptest\0version=1.2.3\0license=GPL v2\0author=mayhem\0description=kptools fixture\0";
int kptest_init(void) { return 0; }
