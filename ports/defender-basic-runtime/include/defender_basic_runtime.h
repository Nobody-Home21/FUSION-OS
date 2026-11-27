#ifndef DEFENDER_BASIC_RUNTIME_H
#define DEFENDER_BASIC_RUNTIME_H

#include <stddef.h>
#include <stdint.h>
#include "dos_runtime.h"

#define DB_RUNTIME_ABI 1
#define DB_MAX_CONTROLS 128
#define DB_TEXT_CAPACITY 160
#define DB_HEAP_BYTES (512U * 1024U)

#define DB_CONTROL_FORM 0
#define DB_CONTROL_LABEL 1
#define DB_CONTROL_TEXTBOX 2
#define DB_CONTROL_BUTTON 3
#define DB_CONTROL_CHECKBOX 4
#define DB_CONTROL_RADIOBUTTON 5
#define DB_CONTROL_LISTBOX 6
#define DB_CONTROL_COMBOBOX 7
#define DB_CONTROL_PICTUREBOX 8
#define DB_CONTROL_PROGRESSBAR 9
#define DB_CONTROL_SLIDER 10
#define DB_CONTROL_TABCONTROL 11
#define DB_CONTROL_MENU 12
#define DB_CONTROL_TOOLBAR 13
#define DB_CONTROL_STATUSBAR 14
#define DB_CONTROL_TIMER 15

#define DB_PROPERTY_TEXT 1
#define DB_PROPERTY_LEFT 2
#define DB_PROPERTY_TOP 3
#define DB_PROPERTY_WIDTH 4
#define DB_PROPERTY_HEIGHT 5
#define DB_PROPERTY_VISIBLE 6
#define DB_PROPERTY_ENABLED 7
#define DB_PROPERTY_CHECKED 8
#define DB_PROPERTY_VALUE 9
#define DB_PROPERTY_MINIMUM 10
#define DB_PROPERTY_MAXIMUM 11

#define DB_EVENT_LOAD 1
#define DB_EVENT_CLICK 2
#define DB_EVENT_DOUBLE_CLICK 3
#define DB_EVENT_CHANGE 4
#define DB_EVENT_KEY_DOWN 5
#define DB_EVENT_CLOSE 6

#define DB_OP_ADD 1
#define DB_OP_SUBTRACT 2
#define DB_OP_MULTIPLY 3
#define DB_OP_DIVIDE 4
#define DB_OP_CONCAT 5
#define DB_OP_EQUAL 6
#define DB_OP_NOT_EQUAL 7
#define DB_OP_LESS 8
#define DB_OP_LESS_EQUAL 9
#define DB_OP_GREATER 10
#define DB_OP_GREATER_EQUAL 11
#define DB_OP_AND 12
#define DB_OP_OR 13

#define DB_UNARY_IDENTITY 0
#define DB_UNARY_NEGATE 1
#define DB_UNARY_NOT 2

#define DB_VALUE_NOTHING 0
#define DB_VALUE_LONG 1
#define DB_VALUE_DOUBLE 2
#define DB_VALUE_BOOLEAN 3
#define DB_VALUE_STRING 4
#define DB_VALUE_CONTROL 5

typedef struct db_value {
    uint32_t type;
    uint32_t reserved;
    union {
        int64_t integer;
        double real;
        const char *text;
        int control_id;
    } data;
} db_value;

typedef void (*db_event_handler)(int control_id, int event_type);

db_value db_nothing(void);
db_value db_long(int64_t value);
db_value db_double(double value);
db_value db_bool(int value);
db_value db_string(const char *value);
db_value db_control_ref(int control_id);
int db_truthy(db_value value);
int64_t db_to_long(db_value value);
double db_to_double(db_value value);
const char *db_to_text(db_value value);
int db_text_equal(const char *left, const char *right);
db_value db_binary(int operation, db_value left, db_value right);
db_value db_unary(int operation, db_value value);
int db_for_continue(db_value current, db_value end, db_value step);

int db_app_begin(const char *title, int width, int height);
int db_control_add(int id, int kind, const char *name, const char *text,
    int left, int top, int width, int height, int visible, int enabled);
db_value db_control_get(int id, int property);
void db_control_set(int id, int property, db_value value);
int db_app_run(db_event_handler handler);
void db_app_close(void);
void db_sequence(uint32_t sequence);
uint32_t db_current_sequence(void);

void db_print_value(db_value value);
void db_message_value(db_value value);
db_value db_builtin_print(db_value value);
db_value db_builtin_message(db_value value);
db_value db_builtin_len(db_value value);
db_value db_builtin_val(db_value value);
db_value db_builtin_cstr(db_value value);
db_value db_builtin_clng(db_value value);
db_value db_builtin_cdbl(db_value value);
db_value db_builtin_get_text(db_value control);
db_value db_builtin_set_text(db_value control, db_value value);
db_value db_builtin_close(void);
db_value db_builtin_sleep(db_value milliseconds);
db_value db_builtin_now(void);

#endif
