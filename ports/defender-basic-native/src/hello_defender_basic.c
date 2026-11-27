#include "defender_basic_runtime.h"

#define ID_LABEL 1
#define ID_BUTTON 2

static void application_event(int control_id, int event_type)
{
    if (control_id == ID_BUTTON && event_type == DB_EVENT_CLICK)
        db_message_value(db_string("Hello from Fusion Basic and Fusion OS!"));
}

int main(int argc, char **argv)
{
    (void)argc; (void)argv;
    if (!db_app_begin("My First Fusion OS App", 640, 420)) return 2;
    db_control_add(ID_LABEL, DB_CONTROL_LABEL, "WelcomeLabel", "Hello! Click the button below.", 40, 60, 280, 24, 1, 1);
    db_control_add(ID_BUTTON, DB_CONTROL_BUTTON, "HelloButton", "Say Hello", 40, 104, 120, 32, 1, 1);
    return db_app_run(application_event);
}
