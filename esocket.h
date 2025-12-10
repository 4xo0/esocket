#ifndef ESOCKET_H
#define ESOCKET_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifdef ESOCKET_EXPORTS
#define ES_API __declspec(dllexport)
#else
#define ES_API __declspec(dllimport)
#endif

typedef struct es_context es_context_t;

typedef enum {
    ES_EVENT_CONNECT,
    ES_EVENT_DATA,
    ES_EVENT_CLOSE,
    ES_EVENT_ERROR
} es_event_type;

typedef struct {
    es_event_type type;
    es_context_t* client;
    const char* data;
    size_t len;
    int error;
} es_event_t;

typedef void (*es_callback_t)(es_event_t* evt);

ES_API int es_init(int num_threads);
ES_API void es_cleanup(void);

ES_API int es_listen(const char* ip, uint16_t port, es_callback_t cb);
ES_API int es_listen_ws(const char* ip, uint16_t port, es_callback_t cb);
ES_API int es_connect(const char* ip, uint16_t port, es_callback_t cb);

ES_API int es_send(es_context_t* ctx, const void* data, size_t len);
ES_API void es_close(es_context_t* ctx);
ES_API void* es_get_userdata(es_context_t* ctx);
ES_API void es_set_userdata(es_context_t* ctx, void* ud);

#ifdef __cplusplus
}
#endif

#endif
