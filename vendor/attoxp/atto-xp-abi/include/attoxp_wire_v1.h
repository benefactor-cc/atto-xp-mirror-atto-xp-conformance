#ifndef ATTOXP_WIRE_V1_H
#define ATTOXP_WIRE_V1_H
/* Wire format v1: the bytes inside axp_ui_batch_v1.encoded_data.
 *
 * Little-endian, unaligned, no padding. Operations, in order:
 *
 *   CREATE      u8 op=1, u8 kind, u16 0, u32 id, u32 parent, i64 action,
 *               u32 text_len, text_len bytes
 *   SET_TEXT    u8 op=2, u8[3] 0, u32 id, u32 text_len, text_len bytes
 *   SET_ACTION  u8 op=3, u8[3] 0, u32 id, i64 action
 *   REMOVE      u8 op=4, u8[3] 0, u32 id
 *
 * Node ids run 1..AXP_UI_MAX_NODES. Parent 0 means the scene root; only id 1
 * may use it. A batch is applied all-or-nothing: validate the whole batch
 * against a staged copy of the tree before touching any native view. */
#include <stddef.h>
#include <stdint.h>
#include "attoxp_guest_abi_v1.h"
#include "attoxp_ui_abi_v1.h"
#ifdef __cplusplus
extern "C" {
#endif

#define AXP_UI_MAX_NODES 128u
#define AXP_UI_MAX_TEXT_BYTES 512u

typedef enum axp_wire_op_code {
  AXP_WIRE_CREATE = 1,
  AXP_WIRE_SET_TEXT = 2,
  AXP_WIRE_SET_ACTION = 3,
  AXP_WIRE_REMOVE = 4
} axp_wire_op_code;

typedef struct axp_wire_op {
  uint8_t code;
  uint8_t kind;
  uint32_t id;
  uint32_t parent;
  int64_t action;
  const uint8_t *text; /* borrowed from the batch; not NUL-terminated */
  uint32_t text_len;
} axp_wire_op;

typedef struct axp_wire_cursor {
  const uint8_t *data;
  size_t size;
  size_t offset;
} axp_wire_cursor;

typedef struct axp_wire_node {
  uint8_t live;
  uint8_t kind;
  uint32_t parent;
  uint32_t children;
  int64_t action;
} axp_wire_node;

/* Index 0 is unused so that a node's id is its index. */
typedef struct axp_wire_tree {
  axp_wire_node nodes[AXP_UI_MAX_NODES + 1u];
  uint32_t live_count;
} axp_wire_tree;

typedef struct axp_wire_writer {
  uint8_t *data;
  size_t capacity;
  size_t size;
  uint32_t op_count;
  int overflowed;
} axp_wire_writer;

void axp_wire_tree_init(axp_wire_tree *tree);

/* Strict UTF-8: rejects overlongs, surrogates, > U+10FFFF, truncation, and NUL
 * (native toolkits take C strings, so NUL would silently truncate text). */
int axp_wire_valid_text(const uint8_t *text, size_t len);

void axp_wire_cursor_init(axp_wire_cursor *cursor, const uint8_t *data, size_t size);
/* Returns 1 with *op filled, 0 at a clean end, -1 on malformed input. */
int axp_wire_next(axp_wire_cursor *cursor, axp_wire_op *op);

/* Validates a complete batch against `before` and writes the result to `after`.
 * Rejects any overlap of the output tree with the input tree or wire bytes.
 * Never mutates `before`; `after` is only meaningful on AXP_UI_OK. */
axp_ui_result axp_wire_validate(const axp_wire_tree *before,
                                const uint8_t *data, size_t size,
                                uint32_t operation_count,
                                axp_wire_tree *after);

void axp_wire_writer_init(axp_wire_writer *writer, uint8_t *data, size_t capacity);
void axp_wire_write_create(axp_wire_writer *writer, uint8_t kind, uint32_t id,
                           uint32_t parent, int64_t action,
                           const uint8_t *text, uint32_t text_len);
void axp_wire_write_set_text(axp_wire_writer *writer, uint32_t id,
                             const uint8_t *text, uint32_t text_len);
void axp_wire_write_set_action(axp_wire_writer *writer, uint32_t id, int64_t action);
void axp_wire_write_remove(axp_wire_writer *writer, uint32_t id);

#ifdef __cplusplus
}
#endif
#endif
