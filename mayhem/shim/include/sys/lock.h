typedef unsigned int _LOCK_T;
typedef struct { _LOCK_T lock; unsigned int thread_tag; unsigned int counter; } _LOCK_RECURSIVE_T;
