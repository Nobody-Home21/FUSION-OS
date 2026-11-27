#include "defender_basic_runtime.h"

#define DB_COLOR_DESKTOP 0xFF3A6EA5U
#define DB_COLOR_FACE 0xFFECE9D8U
#define DB_COLOR_FACE_DARK 0xFFD4D0C8U
#define DB_COLOR_LIGHT 0xFFFFFFFFU
#define DB_COLOR_SHADOW 0xFF808080U
#define DB_COLOR_DARK 0xFF404040U
#define DB_COLOR_TEXT 0xFF000000U
#define DB_COLOR_TITLE_A 0xFF0A246AU
#define DB_COLOR_TITLE_B 0xFFA6CAF0U
#define DB_COLOR_HIGHLIGHT 0xFF316AC5U
#define DB_COLOR_DISABLED 0xFF8A8A8AU
#define DB_COLOR_FIELD 0xFFFFFFFFU

struct db_control_state {
    int used;
    int id;
    int kind;
    int left;
    int top;
    int width;
    int height;
    int visible;
    int enabled;
    int checked;
    int value;
    int minimum;
    int maximum;
    char name[64];
    char text[DB_TEXT_CAPACITY];
};

static struct dos_surface_descriptor db_surface;
static struct db_control_state db_controls[DB_MAX_CONTROLS];
static uint8_t db_heap[DB_HEAP_BYTES];
static size_t db_heap_position;
static int db_width;
static int db_height;
static int db_running;
static int db_focused_control;
static int db_pressed_control;
static int db_hovered_control;
static uint32_t db_sequence_number;
static db_event_handler db_handler;
static char db_title[DB_TEXT_CAPACITY];
static char db_number_buffer[8][64];
static unsigned int db_number_slot;

static void *db_alloc(size_t bytes)
{
    size_t aligned = (bytes + 7U) & ~7U;
    if (aligned == 0 || aligned > DB_HEAP_BYTES - db_heap_position) return 0;
    void *result = db_heap + db_heap_position;
    db_heap_position += aligned;
    return result;
}

static int db_copy_text(char *destination, size_t capacity, const char *source)
{
    size_t index = 0;
    if (destination == 0 || capacity == 0) return 0;
    if (source != 0) {
        while (source[index] != 0 && index + 1 < capacity) {
            unsigned char value = (unsigned char)source[index];
            destination[index] = value >= 0x20 && value <= 0x7E ? (char)value : '?';
            index++;
        }
    }
    destination[index] = 0;
    return (int)index;
}

static int db_text_length(const char *value)
{
    int length = 0;
    if (value == 0) return 0;
    while (value[length] != 0 && length < 32767) length++;
    return length;
}

int db_text_equal(const char *left, const char *right)
{
    int index = 0;
    if (left == 0 || right == 0) return left == right;
    while (left[index] != 0 && right[index] != 0) {
        char a = left[index];
        char b = right[index];
        if (a >= 'a' && a <= 'z') a = (char)(a - 32);
        if (b >= 'a' && b <= 'z') b = (char)(b - 32);
        if (a != b) return 0;
        index++;
    }
    return left[index] == right[index];
}

static char *db_clone_text(const char *value)
{
    int length = db_text_length(value);
    char *copy = (char *)db_alloc((size_t)length + 1U);
    if (copy == 0) return "";
    db_copy_text(copy, (size_t)length + 1U, value);
    return copy;
}

static char *db_concat_text(const char *left, const char *right)
{
    int left_length = db_text_length(left);
    int right_length = db_text_length(right);
    if ((size_t)left_length + (size_t)right_length + 1U > DB_HEAP_BYTES) return "";
    char *result = (char *)db_alloc((size_t)left_length + (size_t)right_length + 1U);
    int index;
    if (result == 0) return "";
    for (index = 0; index < left_length; index++) result[index] = left[index];
    for (index = 0; index < right_length; index++) result[left_length + index] = right[index];
    result[left_length + right_length] = 0;
    return result;
}

static char *db_format_long(int64_t value)
{
    char *buffer = db_number_buffer[db_number_slot++ & 7U];
    char temporary[32];
    int position = 0;
    int negative = value < 0;
    uint64_t magnitude = negative ? (uint64_t)(-(value + 1)) + 1U : (uint64_t)value;
    do {
        temporary[position++] = (char)('0' + (magnitude % 10U));
        magnitude /= 10U;
    } while (magnitude != 0 && position < 30);
    int output = 0;
    if (negative) buffer[output++] = '-';
    while (position != 0) buffer[output++] = temporary[--position];
    buffer[output] = 0;
    return buffer;
}

static char *db_format_double(double value)
{
    char *buffer = db_number_buffer[db_number_slot++ & 7U];
    int position = 0;
    if (value < 0) { buffer[position++] = '-'; value = -value; }
    if (value > 9223372036854775807.0) {
        db_copy_text(buffer + position, 64U - (size_t)position, "NUMBER TOO LARGE");
        return buffer;
    }
    int64_t whole = (int64_t)value;
    const char *whole_text = db_format_long(whole);
    int index = 0;
    while (whole_text[index] != 0 && position < 55) buffer[position++] = whole_text[index++];
    double fraction = value - (double)whole;
    if (fraction > 0.0000001 && position < 55) {
        buffer[position++] = '.';
        int digits = 0;
        while (digits < 6 && fraction > 0.0000001) {
            fraction *= 10.0;
            int digit = (int)fraction;
            buffer[position++] = (char)('0' + digit);
            fraction -= digit;
            digits++;
        }
        while (position > 0 && buffer[position - 1] == '0') position--;
        if (position > 0 && buffer[position - 1] == '.') position--;
    }
    buffer[position] = 0;
    return buffer;
}

db_value db_nothing(void) { db_value result = { DB_VALUE_NOTHING, 0, { .integer = 0 } }; return result; }
db_value db_long(int64_t value) { db_value result = { DB_VALUE_LONG, 0, { .integer = value } }; return result; }
db_value db_double(double value) { db_value result = { DB_VALUE_DOUBLE, 0, { .real = value } }; return result; }
db_value db_bool(int value) { db_value result = { DB_VALUE_BOOLEAN, 0, { .integer = value != 0 } }; return result; }
db_value db_string(const char *value) { db_value result = { DB_VALUE_STRING, 0, { .text = value == 0 ? "" : value } }; return result; }
db_value db_control_ref(int control_id) { db_value result = { DB_VALUE_CONTROL, 0, { .control_id = control_id } }; return result; }

int db_truthy(db_value value)
{
    if (value.type == DB_VALUE_BOOLEAN || value.type == DB_VALUE_LONG) return value.data.integer != 0;
    if (value.type == DB_VALUE_DOUBLE) return value.data.real != 0.0;
    if (value.type == DB_VALUE_STRING) return value.data.text != 0 && value.data.text[0] != 0;
    if (value.type == DB_VALUE_CONTROL) return value.data.control_id != 0;
    return 0;
}

int64_t db_to_long(db_value value)
{
    if (value.type == DB_VALUE_LONG || value.type == DB_VALUE_BOOLEAN) return value.data.integer;
    if (value.type == DB_VALUE_DOUBLE) return (int64_t)value.data.real;
    if (value.type == DB_VALUE_CONTROL) return value.data.control_id;
    if (value.type == DB_VALUE_STRING && value.data.text != 0) {
        int negative = 0;
        int index = 0;
        int64_t result = 0;
        if (value.data.text[0] == '-') { negative = 1; index++; }
        while (value.data.text[index] >= '0' && value.data.text[index] <= '9') {
            result = result * 10 + (value.data.text[index] - '0');
            index++;
        }
        return negative ? -result : result;
    }
    return 0;
}

double db_to_double(db_value value)
{
    if (value.type == DB_VALUE_DOUBLE) return value.data.real;
    return (double)db_to_long(value);
}

const char *db_to_text(db_value value)
{
    if (value.type == DB_VALUE_STRING) return value.data.text == 0 ? "" : value.data.text;
    if (value.type == DB_VALUE_LONG) return db_format_long(value.data.integer);
    if (value.type == DB_VALUE_DOUBLE) return db_format_double(value.data.real);
    if (value.type == DB_VALUE_BOOLEAN) return value.data.integer != 0 ? "True" : "False";
    if (value.type == DB_VALUE_CONTROL) return db_format_long(value.data.control_id);
    return "";
}

static int db_compare_values(db_value left, db_value right)
{
    if (left.type == DB_VALUE_STRING || right.type == DB_VALUE_STRING) {
        const char *a = db_to_text(left);
        const char *b = db_to_text(right);
        int index = 0;
        while (a[index] != 0 && b[index] != 0 && a[index] == b[index]) index++;
        return (unsigned char)a[index] - (unsigned char)b[index];
    }
    double a = db_to_double(left);
    double b = db_to_double(right);
    return a < b ? -1 : a > b ? 1 : 0;
}

db_value db_binary(int operation, db_value left, db_value right)
{
    if (operation == DB_OP_CONCAT || left.type == DB_VALUE_STRING || right.type == DB_VALUE_STRING) {
        if (operation == DB_OP_EQUAL) return db_bool(db_compare_values(left, right) == 0);
        if (operation == DB_OP_NOT_EQUAL) return db_bool(db_compare_values(left, right) != 0);
        if (operation == DB_OP_LESS) return db_bool(db_compare_values(left, right) < 0);
        if (operation == DB_OP_LESS_EQUAL) return db_bool(db_compare_values(left, right) <= 0);
        if (operation == DB_OP_GREATER) return db_bool(db_compare_values(left, right) > 0);
        if (operation == DB_OP_GREATER_EQUAL) return db_bool(db_compare_values(left, right) >= 0);
        return db_string(db_concat_text(db_to_text(left), db_to_text(right)));
    }
    if (operation == DB_OP_EQUAL) return db_bool(db_compare_values(left, right) == 0);
    if (operation == DB_OP_NOT_EQUAL) return db_bool(db_compare_values(left, right) != 0);
    if (operation == DB_OP_LESS) return db_bool(db_compare_values(left, right) < 0);
    if (operation == DB_OP_LESS_EQUAL) return db_bool(db_compare_values(left, right) <= 0);
    if (operation == DB_OP_GREATER) return db_bool(db_compare_values(left, right) > 0);
    if (operation == DB_OP_GREATER_EQUAL) return db_bool(db_compare_values(left, right) >= 0);
    if (operation == DB_OP_AND) return db_bool(db_truthy(left) && db_truthy(right));
    if (operation == DB_OP_OR) return db_bool(db_truthy(left) || db_truthy(right));
    if (left.type == DB_VALUE_DOUBLE || right.type == DB_VALUE_DOUBLE) {
        double a = db_to_double(left);
        double b = db_to_double(right);
        if (operation == DB_OP_ADD) return db_double(a + b);
        if (operation == DB_OP_SUBTRACT) return db_double(a - b);
        if (operation == DB_OP_MULTIPLY) return db_double(a * b);
        if (operation == DB_OP_DIVIDE) return b == 0.0 ? db_nothing() : db_double(a / b);
    } else {
        int64_t a = db_to_long(left);
        int64_t b = db_to_long(right);
        if (operation == DB_OP_ADD) return db_long(a + b);
        if (operation == DB_OP_SUBTRACT) return db_long(a - b);
        if (operation == DB_OP_MULTIPLY) return db_long(a * b);
        if (operation == DB_OP_DIVIDE) return b == 0 ? db_nothing() : db_long(a / b);
    }
    return db_nothing();
}

db_value db_unary(int operation, db_value value)
{
    if (operation == DB_UNARY_NOT) return db_bool(!db_truthy(value));
    if (operation == DB_UNARY_NEGATE) return value.type == DB_VALUE_DOUBLE ?
        db_double(-value.data.real) : db_long(-db_to_long(value));
    return value;
}

int db_for_continue(db_value current, db_value end, db_value step)
{
    double s = db_to_double(step);
    return s >= 0.0 ? db_to_double(current) <= db_to_double(end) :
        db_to_double(current) >= db_to_double(end);
}

static void db_put_pixel(int x, int y, uint32_t color)
{
    if (x < 0 || y < 0 || x >= db_width || y >= db_height || db_surface.address == 0) return;
    ((uint32_t *)(uintptr_t)db_surface.address)[(size_t)y * (db_surface.stride / 4U) + (size_t)x] = color;
}

static void db_fill_rect(int x, int y, int width, int height, uint32_t color)
{
    if (width <= 0 || height <= 0) return;
    if (x < 0) { width += x; x = 0; }
    if (y < 0) { height += y; y = 0; }
    if (x + width > db_width) width = db_width - x;
    if (y + height > db_height) height = db_height - y;
    if (width <= 0 || height <= 0) return;
    for (int row = 0; row < height; row++) {
        uint32_t *destination = (uint32_t *)(uintptr_t)db_surface.address +
            (size_t)(y + row) * (db_surface.stride / 4U) + (size_t)x;
        for (int column = 0; column < width; column++) destination[column] = color;
    }
}

static void db_line_h(int x, int y, int width, uint32_t color) { db_fill_rect(x, y, width, 1, color); }
static void db_line_v(int x, int y, int height, uint32_t color) { db_fill_rect(x, y, 1, height, color); }

static void db_frame_raised(int x, int y, int width, int height)
{
    db_line_h(x, y, width, DB_COLOR_LIGHT);
    db_line_v(x, y, height, DB_COLOR_LIGHT);
    db_line_h(x, y + height - 2, width, DB_COLOR_SHADOW);
    db_line_v(x + width - 2, y, height, DB_COLOR_SHADOW);
    db_line_h(x + 1, y + height - 1, width - 1, DB_COLOR_DARK);
    db_line_v(x + width - 1, y + 1, height - 1, DB_COLOR_DARK);
}

static void db_frame_sunken(int x, int y, int width, int height)
{
    db_line_h(x, y, width, DB_COLOR_DARK);
    db_line_v(x, y, height, DB_COLOR_DARK);
    db_line_h(x + 1, y + 1, width - 2, DB_COLOR_SHADOW);
    db_line_v(x + 1, y + 1, height - 2, DB_COLOR_SHADOW);
    db_line_h(x + 1, y + height - 1, width - 1, DB_COLOR_LIGHT);
    db_line_v(x + width - 1, y + 1, height - 1, DB_COLOR_LIGHT);
}

static uint8_t db_glyph_row(char character, int row)
{
    static const uint8_t digits[10][7] = {
        {14,17,19,21,25,17,14},{4,12,4,4,4,4,14},{14,17,1,2,4,8,31},
        {30,1,1,14,1,1,30},{2,6,10,18,31,2,2},{31,16,16,30,1,1,30},
        {14,16,16,30,17,17,14},{31,1,2,4,8,8,8},{14,17,17,14,17,17,14},
        {14,17,17,15,1,1,14}
    };
    static const uint8_t letters[26][7] = {
        {14,17,17,31,17,17,17},{30,17,17,30,17,17,30},{14,17,16,16,16,17,14},
        {30,17,17,17,17,17,30},{31,16,16,30,16,16,31},{31,16,16,30,16,16,16},
        {14,17,16,23,17,17,15},{17,17,17,31,17,17,17},{14,4,4,4,4,4,14},
        {7,2,2,2,2,18,12},{17,18,20,24,20,18,17},{16,16,16,16,16,16,31},
        {17,27,21,21,17,17,17},{17,25,21,19,17,17,17},{14,17,17,17,17,17,14},
        {30,17,17,30,16,16,16},{14,17,17,17,21,18,13},{30,17,17,30,20,18,17},
        {15,16,16,14,1,1,30},{31,4,4,4,4,4,4},{17,17,17,17,17,17,14},
        {17,17,17,17,17,10,4},{17,17,17,21,21,21,10},{17,17,10,4,10,17,17},
        {17,17,10,4,4,4,4},{31,1,2,4,8,16,31}
    };
    if (row < 0 || row >= 7) return 0;
    if (character >= 'a' && character <= 'z') character = (char)(character - 32);
    if (character >= '0' && character <= '9') return digits[character - '0'][row];
    if (character >= 'A' && character <= 'Z') return letters[character - 'A'][row];
    switch (character) {
        case ' ': return 0;
        case '.': return row == 6 ? 4 : 0;
        case ',': return row == 5 ? 4 : row == 6 ? 8 : 0;
        case ':': return row == 2 || row == 5 ? 4 : 0;
        case ';': return row == 2 || row == 5 ? 4 : row == 6 ? 8 : 0;
        case '!': return row < 5 ? 4 : row == 6 ? 4 : 0;
        case '?': return row == 0 ? 14 : row == 1 ? 17 : row == 2 ? 2 : row == 3 ? 4 : row == 5 ? 4 : 0;
        case '-': return row == 3 ? 14 : 0;
        case '_': return row == 6 ? 31 : 0;
        case '+': return row == 3 ? 14 : row == 2 || row == 4 ? 4 : 0;
        case '/': return (uint8_t)(1U << (row < 5 ? 4 - row : 0));
        case '\\': return (uint8_t)(1U << (row < 5 ? row : 4));
        case '(': return row == 0 || row == 6 ? 2 : 4;
        case ')': return row == 0 || row == 6 ? 8 : 4;
        case '[': return row == 0 || row == 6 ? 6 : 4;
        case ']': return row == 0 || row == 6 ? 12 : 4;
        case '=': return row == 2 || row == 4 ? 14 : 0;
        case '<': return row == 2 ? 2 : row == 3 ? 4 : row == 4 ? 8 : 0;
        case '>': return row == 2 ? 8 : row == 3 ? 4 : row == 4 ? 2 : 0;
        case '"': return row < 2 ? 10 : 0;
        case '\'': return row < 2 ? 4 : 0;
        case '#': return row == 1 || row == 5 ? 10 : row == 2 || row == 4 ? 31 : 10;
        case '%': return row == 0 ? 17 : row == 1 ? 2 : row == 3 ? 4 : row == 5 ? 8 : row == 6 ? 17 : 0;
        case '&': return row == 0 ? 12 : row == 1 ? 18 : row == 2 ? 20 : row == 3 ? 8 : row == 4 ? 21 : row == 5 ? 18 : 13;
        default: return row == 0 || row == 6 ? 31 : row == 1 || row == 5 ? 17 : 0;
    }
}

static void db_draw_char(int x, int y, char character, uint32_t foreground, uint32_t background)
{
    for (int row = 0; row < 7; row++) {
        uint8_t bits = db_glyph_row(character, row);
        for (int column = 0; column < 5; column++) {
            uint32_t color = (bits & (1U << (4 - column))) != 0 ? foreground : background;
            db_put_pixel(x + column, y + row, color);
        }
    }
}

static void db_draw_text(int x, int y, const char *text, uint32_t foreground, uint32_t background, int max_width)
{
    int position = 0;
    int origin_x = x;
    if (text == 0) return;
    while (text[position] != 0) {
        if (text[position] == '\n') { y += 9; x = origin_x; position++; continue; }
        if (max_width > 0 && x + 6 > origin_x + max_width) { y += 9; x = origin_x; }
        db_draw_char(x, y, text[position], foreground, background);
        x += 6;
        position++;
    }
}

static struct db_control_state *db_find_control(int id)
{
    for (int index = 0; index < DB_MAX_CONTROLS; index++)
        if (db_controls[index].used && db_controls[index].id == id) return &db_controls[index];
    return 0;
}

static struct db_control_state *db_hit_test(int x, int y)
{
    for (int index = DB_MAX_CONTROLS - 1; index >= 0; index--) {
        struct db_control_state *control = &db_controls[index];
        if (!control->used || !control->visible || !control->enabled) continue;
        if (x >= control->left && y >= control->top && x < control->left + control->width && y < control->top + control->height)
            return control;
    }
    return 0;
}

static void db_draw_control(struct db_control_state *control)
{
    if (control == 0 || !control->used || !control->visible) return;
    uint32_t text_color = control->enabled ? DB_COLOR_TEXT : DB_COLOR_DISABLED;
    int x = control->left;
    int y = control->top;
    int width = control->width;
    int height = control->height;
    switch (control->kind) {
        case DB_CONTROL_LABEL:
            db_fill_rect(x, y, width, height, DB_COLOR_FACE);
            db_draw_text(x, y + (height > 7 ? (height - 7) / 2 : 0), control->text, text_color, DB_COLOR_FACE, width);
            break;
        case DB_CONTROL_BUTTON:
            db_fill_rect(x, y, width, height, DB_COLOR_FACE);
            if (db_pressed_control == control->id) db_frame_sunken(x, y, width, height);
            else db_frame_raised(x, y, width, height);
            db_draw_text(x + 8, y + (height - 7) / 2, control->text, text_color, DB_COLOR_FACE, width - 16);
            if (db_focused_control == control->id) {
                db_line_h(x + 4, y + 4, width - 8, DB_COLOR_DARK);
                db_line_h(x + 4, y + height - 5, width - 8, DB_COLOR_DARK);
            }
            break;
        case DB_CONTROL_TEXTBOX:
            db_fill_rect(x, y, width, height, DB_COLOR_FIELD);
            db_frame_sunken(x, y, width, height);
            db_draw_text(x + 4, y + (height - 7) / 2, control->text, text_color, DB_COLOR_FIELD, width - 8);
            if (db_focused_control == control->id) {
                int caret = x + 4 + db_text_length(control->text) * 6;
                if (caret > x + width - 5) caret = x + width - 5;
                db_line_v(caret, y + 4, height - 8, DB_COLOR_TEXT);
            }
            break;
        case DB_CONTROL_CHECKBOX:
        case DB_CONTROL_RADIOBUTTON:
            db_fill_rect(x, y, width, height, DB_COLOR_FACE);
            if (control->kind == DB_CONTROL_CHECKBOX) {
                db_fill_rect(x, y + (height - 13) / 2, 13, 13, DB_COLOR_FIELD);
                db_frame_sunken(x, y + (height - 13) / 2, 13, 13);
                if (control->checked) {
                    db_line_h(x + 3, y + height / 2, 3, DB_COLOR_TEXT);
                    db_line_v(x + 5, y + height / 2 - 1, 4, DB_COLOR_TEXT);
                    db_line_h(x + 5, y + height / 2 + 2, 5, DB_COLOR_TEXT);
                }
            } else {
                int cy = y + height / 2;
                for (int dy = -5; dy <= 5; dy++) for (int dx = -5; dx <= 5; dx++) {
                    int distance = dx * dx + dy * dy;
                    if (distance >= 18 && distance <= 30) db_put_pixel(x + 6 + dx, cy + dy, DB_COLOR_DARK);
                    else if (distance < 18) db_put_pixel(x + 6 + dx, cy + dy,
                        control->checked && distance < 7 ? DB_COLOR_TEXT : DB_COLOR_FIELD);
                }
            }
            db_draw_text(x + 18, y + (height - 7) / 2, control->text, text_color, DB_COLOR_FACE, width - 18);
            break;
        case DB_CONTROL_PROGRESSBAR: {
            db_fill_rect(x, y, width, height, DB_COLOR_FIELD);
            db_frame_sunken(x, y, width, height);
            int range = control->maximum - control->minimum;
            int progress = range <= 0 ? 0 : (control->value - control->minimum) * (width - 4) / range;
            if (progress < 0) progress = 0;
            if (progress > width - 4) progress = width - 4;
            db_fill_rect(x + 2, y + 2, progress, height - 4, DB_COLOR_HIGHLIGHT);
            break;
        }
        case DB_CONTROL_SLIDER: {
            db_fill_rect(x, y, width, height, DB_COLOR_FACE);
            int track_y = y + height / 2;
            db_fill_rect(x + 5, track_y - 1, width - 10, 3, DB_COLOR_SHADOW);
            int range = control->maximum - control->minimum;
            int knob_x = range <= 0 ? x + 5 : x + 5 + (control->value - control->minimum) * (width - 18) / range;
            db_fill_rect(knob_x, track_y - 7, 12, 15, DB_COLOR_FACE);
            db_frame_raised(knob_x, track_y - 7, 12, 15);
            break;
        }
        case DB_CONTROL_LISTBOX:
        case DB_CONTROL_COMBOBOX:
            db_fill_rect(x, y, width, height, DB_COLOR_FIELD);
            db_frame_sunken(x, y, width, height);
            db_draw_text(x + 4, y + 4, control->text, text_color, DB_COLOR_FIELD, width - 8);
            break;
        case DB_CONTROL_PICTUREBOX:
            db_fill_rect(x, y, width, height, 0xFFC0C0C0U);
            db_frame_sunken(x, y, width, height);
            db_draw_text(x + 6, y + 6, control->text[0] ? control->text : "PICTURE", DB_COLOR_DARK, 0xFFC0C0C0U, width - 12);
            break;
        case DB_CONTROL_TABCONTROL:
            db_fill_rect(x, y, width, height, DB_COLOR_FACE);
            db_frame_raised(x, y + 18, width, height - 18);
            db_fill_rect(x + 4, y, 72, 20, DB_COLOR_FACE);
            db_frame_raised(x + 4, y, 72, 20);
            db_draw_text(x + 12, y + 6, control->text[0] ? control->text : "TAB 1", DB_COLOR_TEXT, DB_COLOR_FACE, 56);
            break;
        case DB_CONTROL_MENU:
        case DB_CONTROL_TOOLBAR:
        case DB_CONTROL_STATUSBAR:
            db_fill_rect(x, y, width, height, DB_COLOR_FACE_DARK);
            if (control->kind == DB_CONTROL_STATUSBAR) db_frame_sunken(x, y, width, height);
            else db_frame_raised(x, y, width, height);
            db_draw_text(x + 4, y + (height - 7) / 2, control->text, text_color, DB_COLOR_FACE_DARK, width - 8);
            break;
        default:
            break;
    }
}

static void db_draw_scene(void)
{
    if (db_surface.address == 0) return;
    db_fill_rect(0, 0, db_width, db_height, DB_COLOR_DESKTOP);
    db_fill_rect(4, 4, db_width - 8, db_height - 8, DB_COLOR_FACE);
    db_frame_raised(4, 4, db_width - 8, db_height - 8);
    for (int y = 8; y < 30; y++) {
        uint32_t blend = (uint32_t)((y - 8) * 255 / 22);
        uint32_t red = ((DB_COLOR_TITLE_A >> 16) & 255U) * (255U - blend) / 255U +
            ((DB_COLOR_TITLE_B >> 16) & 255U) * blend / 255U;
        uint32_t green = ((DB_COLOR_TITLE_A >> 8) & 255U) * (255U - blend) / 255U +
            ((DB_COLOR_TITLE_B >> 8) & 255U) * blend / 255U;
        uint32_t blue = (DB_COLOR_TITLE_A & 255U) * (255U - blend) / 255U +
            (DB_COLOR_TITLE_B & 255U) * blend / 255U;
        db_fill_rect(8, y, db_width - 16, 1, 0xFF000000U | (red << 16) | (green << 8) | blue);
    }
    db_draw_text(14, 15, db_title, DB_COLOR_LIGHT, DB_COLOR_TITLE_A, db_width - 70);
    db_fill_rect(db_width - 28, 11, 16, 16, DB_COLOR_FACE);
    db_frame_raised(db_width - 28, 11, 16, 16);
    db_draw_text(db_width - 23, 16, "X", DB_COLOR_TEXT, DB_COLOR_FACE, 6);
    for (int index = 0; index < DB_MAX_CONTROLS; index++) db_draw_control(&db_controls[index]);
}

static void db_present(void)
{
    db_draw_scene();
    (void)dos_platform_call(DOS_PLATFORM_SURFACE_SUBMIT, (unsigned long)db_surface.handle,
        0, 0, (unsigned long)db_width, (unsigned long)db_height, 0);
}

static void db_set_window_title(const char *title)
{
    uint16_t wide[DB_TEXT_CAPACITY];
    int length = 0;
    if (title != 0) while (title[length] != 0 && length < DB_TEXT_CAPACITY - 1) {
        wide[length] = (uint8_t)title[length];
        length++;
    }
    (void)dos_platform_call(DOS_PLATFORM_WINDOW_COMMAND, 1, 0,
        (unsigned long)(uintptr_t)wide, (unsigned long)length, 0, 0);
}

int db_app_begin(const char *title, int width, int height)
{
    if (width < 240 || height < 160 || width > 2048 || height > 2048) return 0;
    for (int index = 0; index < DB_MAX_CONTROLS; index++) db_controls[index].used = 0;
    db_heap_position = 0;
    db_width = width;
    db_height = height;
    db_running = 1;
    db_focused_control = 0;
    db_pressed_control = 0;
    db_hovered_control = 0;
    db_sequence_number = 0;
    db_copy_text(db_title, sizeof(db_title), title == 0 ? "Fusion Basic App" : title);
    if (dos_platform_call(DOS_PLATFORM_SURFACE_CREATE, (unsigned long)width,
        (unsigned long)height, DOS_SURFACE_FORMAT_BGRA8888,
        (unsigned long)(uintptr_t)&db_surface, 0, 0) < 0) return 0;
    db_set_window_title(db_title);
    db_present();
    return 1;
}

int db_control_add(int id, int kind, const char *name, const char *text,
    int left, int top, int width, int height, int visible, int enabled)
{
    if (id <= 0 || db_find_control(id) != 0 || width <= 0 || height <= 0 ||
        left < 0 || top < 30 || left + width > db_width || top + height > db_height) return 0;
    for (int index = 0; index < DB_MAX_CONTROLS; index++) {
        if (db_controls[index].used) continue;
        struct db_control_state *control = &db_controls[index];
        control->used = 1;
        control->id = id;
        control->kind = kind;
        control->left = left;
        control->top = top;
        control->width = width;
        control->height = height;
        control->visible = visible != 0;
        control->enabled = enabled != 0;
        control->checked = 0;
        control->value = 0;
        control->minimum = 0;
        control->maximum = 100;
        db_copy_text(control->name, sizeof(control->name), name);
        db_copy_text(control->text, sizeof(control->text), text);
        return 1;
    }
    return 0;
}

db_value db_control_get(int id, int property)
{
    struct db_control_state *control = db_find_control(id);
    if (control == 0) return db_nothing();
    if (property == DB_PROPERTY_TEXT) return db_string(control->text);
    if (property == DB_PROPERTY_LEFT) return db_long(control->left);
    if (property == DB_PROPERTY_TOP) return db_long(control->top);
    if (property == DB_PROPERTY_WIDTH) return db_long(control->width);
    if (property == DB_PROPERTY_HEIGHT) return db_long(control->height);
    if (property == DB_PROPERTY_VISIBLE) return db_bool(control->visible);
    if (property == DB_PROPERTY_ENABLED) return db_bool(control->enabled);
    if (property == DB_PROPERTY_CHECKED) return db_bool(control->checked);
    if (property == DB_PROPERTY_VALUE) return db_long(control->value);
    if (property == DB_PROPERTY_MINIMUM) return db_long(control->minimum);
    if (property == DB_PROPERTY_MAXIMUM) return db_long(control->maximum);
    return db_nothing();
}

void db_control_set(int id, int property, db_value value)
{
    struct db_control_state *control = db_find_control(id);
    if (control == 0) return;
    if (property == DB_PROPERTY_TEXT) db_copy_text(control->text, sizeof(control->text), db_to_text(value));
    else if (property == DB_PROPERTY_LEFT) control->left = (int)db_to_long(value);
    else if (property == DB_PROPERTY_TOP) control->top = (int)db_to_long(value);
    else if (property == DB_PROPERTY_WIDTH) control->width = (int)db_to_long(value);
    else if (property == DB_PROPERTY_HEIGHT) control->height = (int)db_to_long(value);
    else if (property == DB_PROPERTY_VISIBLE) control->visible = db_truthy(value);
    else if (property == DB_PROPERTY_ENABLED) control->enabled = db_truthy(value);
    else if (property == DB_PROPERTY_CHECKED) control->checked = db_truthy(value);
    else if (property == DB_PROPERTY_VALUE) control->value = (int)db_to_long(value);
    else if (property == DB_PROPERTY_MINIMUM) control->minimum = (int)db_to_long(value);
    else if (property == DB_PROPERTY_MAXIMUM) control->maximum = (int)db_to_long(value);
    db_present();
}

static void db_emit(int control_id, int event_type)
{
    if (db_handler != 0) db_handler(control_id, event_type);
    db_present();
}

static void db_handle_text(struct db_control_state *control, uint32_t codepoint)
{
    if (control == 0 || control->kind != DB_CONTROL_TEXTBOX || codepoint < 0x20 || codepoint > 0x7E) return;
    int length = db_text_length(control->text);
    if (length + 1 >= DB_TEXT_CAPACITY) return;
    control->text[length] = (char)codepoint;
    control->text[length + 1] = 0;
    db_emit(control->id, DB_EVENT_CHANGE);
}

static void db_handle_key(struct db_control_state *control, uint32_t key_code)
{
    if (control == 0 || control->kind != DB_CONTROL_TEXTBOX) return;
    if (key_code == 8 || key_code == 0x0E) {
        int length = db_text_length(control->text);
        if (length > 0) control->text[length - 1] = 0;
        db_emit(control->id, DB_EVENT_CHANGE);
    }
    if (db_handler != 0) db_handler(control->id, DB_EVENT_KEY_DOWN);
}

int db_app_run(db_event_handler handler)
{
    struct dos_platform_event event;
    db_handler = handler;
    db_emit(0, DB_EVENT_LOAD);
    while (db_running) {
        long received = dos_platform_call(DOS_PLATFORM_POLL_EVENT,
            (unsigned long)(uintptr_t)&event, sizeof(event), 0, 0, 0, 0);
        if (received <= 0) {
            (void)dos_call0(DOS_SYS_SCHED_YIELD);
            continue;
        }
        if (event.type == DOS_EVENT_CLOSE) { db_running = 0; db_emit(0, DB_EVENT_CLOSE); break; }
        if (event.type == DOS_EVENT_MOUSE_MOVE) {
            struct db_control_state *hover = db_hit_test(event.x, event.y);
            int next = hover == 0 ? 0 : hover->id;
            if (next != db_hovered_control) { db_hovered_control = next; db_present(); }
        }
        else if (event.type == DOS_EVENT_MOUSE_DOWN) {
            if (event.x >= db_width - 28 && event.x < db_width - 12 && event.y >= 11 && event.y < 27) {
                db_running = 0; db_emit(0, DB_EVENT_CLOSE); break;
            }
            struct db_control_state *control = db_hit_test(event.x, event.y);
            db_pressed_control = control == 0 ? 0 : control->id;
            if (control != 0) db_focused_control = control->id;
            db_present();
        }
        else if (event.type == DOS_EVENT_MOUSE_UP) {
            struct db_control_state *control = db_hit_test(event.x, event.y);
            int clicked = control != 0 && control->id == db_pressed_control;
            db_pressed_control = 0;
            if (clicked) {
                if (control->kind == DB_CONTROL_CHECKBOX || control->kind == DB_CONTROL_RADIOBUTTON)
                    control->checked = !control->checked;
                db_emit(control->id, DB_EVENT_CLICK);
            } else db_present();
        }
        else if (event.type == DOS_EVENT_TEXT) db_handle_text(db_find_control(db_focused_control), event.unicode_code_point);
        else if (event.type == DOS_EVENT_KEY_DOWN) db_handle_key(db_find_control(db_focused_control), event.key_code);
    }
    if (db_surface.handle >= 0)
        (void)dos_platform_call(DOS_PLATFORM_SURFACE_DESTROY, (unsigned long)db_surface.handle, 0, 0, 0, 0, 0);
    db_surface.handle = -1;
    return 0;
}

void db_app_close(void) { db_running = 0; }
void db_sequence(uint32_t sequence) { db_sequence_number = sequence; }
uint32_t db_current_sequence(void) { return db_sequence_number; }

void db_print_value(db_value value) { dos_print(db_to_text(value)); dos_print("\n"); }

void db_message_value(db_value value)
{
    const char *text = db_to_text(value);
    int width = 360;
    int height = 130;
    int x = (db_width - width) / 2;
    int y = (db_height - height) / 2;
    db_fill_rect(x, y, width, height, DB_COLOR_FACE);
    db_frame_raised(x, y, width, height);
    db_fill_rect(x + 4, y + 4, width - 8, 22, DB_COLOR_TITLE_A);
    db_draw_text(x + 10, y + 11, "FUSION BASIC", DB_COLOR_LIGHT, DB_COLOR_TITLE_A, width - 20);
    db_draw_text(x + 16, y + 40, text, DB_COLOR_TEXT, DB_COLOR_FACE, width - 32);
    db_fill_rect(x + width - 92, y + height - 38, 72, 24, DB_COLOR_FACE);
    db_frame_raised(x + width - 92, y + height - 38, 72, 24);
    db_draw_text(x + width - 67, y + height - 29, "OK", DB_COLOR_TEXT, DB_COLOR_FACE, 18);
    (void)dos_platform_call(DOS_PLATFORM_SURFACE_SUBMIT, (unsigned long)db_surface.handle,
        (unsigned long)x, (unsigned long)y, (unsigned long)width, (unsigned long)height, 0);
    for (;;) {
        struct dos_platform_event event;
        long received = dos_platform_call(DOS_PLATFORM_POLL_EVENT,
            (unsigned long)(uintptr_t)&event, sizeof(event), 0, 0, 0, 0);
        if (received <= 0) { (void)dos_call0(DOS_SYS_SCHED_YIELD); continue; }
        if (event.type == DOS_EVENT_KEY_DOWN || event.type == DOS_EVENT_CLOSE) break;
        if (event.type == DOS_EVENT_MOUSE_UP && event.x >= x + width - 92 && event.x < x + width - 20 &&
            event.y >= y + height - 38 && event.y < y + height - 14) break;
    }
    db_present();
}

db_value db_builtin_print(db_value value) { db_print_value(value); return db_nothing(); }
db_value db_builtin_message(db_value value) { db_message_value(value); return db_nothing(); }
db_value db_builtin_len(db_value value) { return db_long(db_text_length(db_to_text(value))); }
db_value db_builtin_val(db_value value) { return db_double(db_to_double(value)); }
db_value db_builtin_cstr(db_value value) { return db_string(db_clone_text(db_to_text(value))); }
db_value db_builtin_clng(db_value value) { return db_long(db_to_long(value)); }
db_value db_builtin_cdbl(db_value value) { return db_double(db_to_double(value)); }
db_value db_builtin_get_text(db_value control) { return db_control_get((int)db_to_long(control), DB_PROPERTY_TEXT); }
db_value db_builtin_set_text(db_value control, db_value value) { db_control_set((int)db_to_long(control), DB_PROPERTY_TEXT, value); return db_nothing(); }
db_value db_builtin_close(void) { db_app_close(); return db_nothing(); }

db_value db_builtin_sleep(db_value milliseconds)
{
    int64_t ticks = db_to_long(milliseconds);
    if (ticks < 0) ticks = 0;
    if (ticks > 60000) ticks = 60000;
    for (int64_t index = 0; index < ticks * 128; index++) (void)dos_call0(DOS_SYS_SCHED_YIELD);
    return db_nothing();
}

db_value db_builtin_now(void)
{
    return db_string("SYSTEM TIME");
}
