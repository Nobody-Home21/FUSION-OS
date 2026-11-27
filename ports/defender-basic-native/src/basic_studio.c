#include "defender_basic_runtime.h"

#define ID_TITLE 1
#define ID_TOOLBOX 2
#define ID_FORM 3
#define ID_CODE 4
#define ID_NEW 5
#define ID_RUN 6
#define ID_BUILD 7
#define ID_STATUS 8
#define ID_HELP 9

static void studio_event(int control_id, int event_type)
{
    if (event_type != DB_EVENT_CLICK) return;
    if (control_id == ID_NEW) {
        db_control_set(ID_STATUS, DB_PROPERTY_TEXT, db_string("New project ready. Add controls, then write an event."));
        db_message_value(db_string("A blank Fusion Basic project is ready. Use the Windows Studio for full drag-and-drop editing and native compilation."));
    }
    else if (control_id == ID_RUN) {
        db_control_set(ID_STATUS, DB_PROPERTY_TEXT, db_string("Preview started."));
        db_message_value(db_string("Hello from a native Fusion OS application!"));
    }
    else if (control_id == ID_BUILD) {
        db_control_set(ID_STATUS, DB_PROPERTY_TEXT, db_string("Build requires the Fusion Basic compiler toolchain."));
        db_message_value(db_string("Projects compile to native Fusion OS ELF64 .DEXE files and capability-declared .DAPP bundles."));
    }
    else if (control_id == ID_HELP) {
        db_message_value(db_string("1. Place a control. 2. Double-click it. 3. Write MessageBox \"Hello!\". 4. Press Run. 5. Build App."));
    }
}

int main(int argc, char **argv)
{
    (void)argc; (void)argv;
    if (!db_app_begin("Fusion Basic Studio", 900, 620)) return 2;
    db_control_add(ID_TITLE, DB_CONTROL_LABEL, "Title", "FUSION BASIC STUDIO - Native Project Companion", 24, 42, 560, 24, 1, 1);
    db_control_add(ID_TOOLBOX, DB_CONTROL_LISTBOX, "Toolbox", "TOOLBOX: Label  TextBox  Button  CheckBox  ListBox", 24, 82, 220, 420, 1, 1);
    db_control_add(ID_FORM, DB_CONTROL_PICTUREBOX, "FormDesigner", "FORM DESIGNER - drag controls here in the full Studio", 260, 82, 400, 310, 1, 1);
    db_control_add(ID_CODE, DB_CONTROL_TEXTBOX, "Code", "Sub Button1_Click(): MessageBox \"Hello!\": End Sub", 260, 410, 600, 76, 1, 1);
    db_control_add(ID_NEW, DB_CONTROL_BUTTON, "NewButton", "New Project", 680, 82, 180, 34, 1, 1);
    db_control_add(ID_RUN, DB_CONTROL_BUTTON, "RunButton", "Run", 680, 126, 180, 34, 1, 1);
    db_control_add(ID_BUILD, DB_CONTROL_BUTTON, "BuildButton", "Build Native App", 680, 170, 180, 34, 1, 1);
    db_control_add(ID_HELP, DB_CONTROL_BUTTON, "HelpButton", "Beginner Guide", 680, 214, 180, 34, 1, 1);
    db_control_add(ID_STATUS, DB_CONTROL_STATUSBAR, "Status", "Ready - Target: Fusion OS native DEXE", 24, 530, 836, 30, 1, 1);
    return db_app_run(studio_event);
}
