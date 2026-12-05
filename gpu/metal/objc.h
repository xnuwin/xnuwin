// The Objective-C runtime from C: classes made at load time, so the plugin builds with no SDK (objc.c)
#pragma once
typedef unsigned long size_t;
typedef void *id, *Class, *SEL, *IMP;

void *dlsym(void *, const char *);
#define RTLD_DEFAULT ((void *)-2)
int snprintf(char *, size_t, const char *, ...);
void *calloc(size_t, size_t);
void free(void *);
void *memcpy(void *, const void *, size_t);
void *memset(void *, int, size_t);
char *getenv(const char *);
int setenv(const char *, const char *, int);
int strcmp(const char *, const char *);

extern Class (*objc_getClass_)(const char *);
extern SEL (*sel_)(const char *);
extern const char *(*sel_name)(SEL);
extern id (*msg)(id, SEL, ...);
extern id (*msg_super)(void *, SEL, ...);
int objc_init(void);

void say(const char *fmt, const char *a, const char *b);
id str(const char *s);                                 // an autoreleased NSString

// A class of the plugin's: a subclass of `base` (NSObject when NULL) with one pointer of state (its C struct), the
// given protocols (NULL-terminated), and a logged 0-stub for any message it has no method for.
Class make_class(const char *name, const char *base, const char *const *protocols);
void add_method(Class c, const char *sel, void *imp, const char *types);
void register_class(Class c);
void **state(id self);                                 // the object's state pointer
id new_object(Class c, void *st);                      // alloc + init, state set (retained: +1)
void release(id o);
id retain(id o);
id autorelease(id o);
void super_dealloc(id self, Class c);

// blocks (completion handlers)
typedef struct { void *isa; int flags, reserved; void (*invoke)(void *, ...); } block;
void *block_copy(void *b);
void block_release(void *b);
