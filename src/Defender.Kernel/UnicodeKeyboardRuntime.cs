// Immutable fallback keymap/compose engine used when the staged Ring-3
// libxkbcommon service is unavailable. It emits Unicode scalar values, keeps
// dead-key and compose state per active seat, and is intentionally allocation
// free so early boot and recovery retain international text input.
internal static class UnicodeKeyboardRuntime
{
    private static uint s_dead;
    private static byte s_composeState;
    private static uint s_composeFirst;

    internal static void Reset()
    {
        s_dead = 0;
        s_composeState = 0;
        s_composeFirst = 0;
    }

    internal static void BeginCompose()
    {
        s_dead = 0;
        s_composeState = 1;
        s_composeFirst = 0;
    }

    internal static bool Process(uint codepoint, out uint first, out uint second)
    {
        first = 0; second = 0;
        if (codepoint == 0) return false;
        if (IsDead(codepoint))
        {
            if (s_dead == codepoint) { first = SpacingDead(codepoint); s_dead = 0; return true; }
            s_dead = codepoint;
            return false;
        }
        if (s_composeState != 0)
        {
            if (s_composeState == 1)
            {
                s_composeFirst = codepoint;
                s_composeState = 2;
                return false;
            }
            uint composed = Compose(s_composeFirst, codepoint);
            if (composed != 0) first = composed;
            else { first = s_composeFirst; second = codepoint; }
            s_composeState = 0;
            s_composeFirst = 0;
            return true;
        }
        if (s_dead != 0)
        {
            uint composed = ApplyDead(s_dead, codepoint);
            if (composed != 0) first = composed;
            else { first = SpacingDead(s_dead); second = codepoint; }
            s_dead = 0;
            return true;
        }
        first = codepoint;
        return true;
    }

    internal static uint Translate(DefenderKeyboardLayout layout, byte scanCode,
        bool shift, bool caps, bool altGraph)
    {
        uint normal = Basic(scanCode);
        if (normal == 0 || normal == 0x08 || normal == 0x09 || normal == 0x0D ||
            normal == 0x1B || normal == (uint)' ') return normal;

        if (layout == DefenderKeyboardLayout.French)
        {
            if (normal == 'q') normal = 'a'; else if (normal == 'a') normal = 'q';
            else if (normal == 'w') normal = 'z'; else if (normal == 'z') normal = 'w';
            else if (scanCode == 0x02) return shift ? (uint)'1' : '&';
            else if (scanCode == 0x03) return shift ? (uint)'2' : 0x00E9; // e acute
            else if (scanCode == 0x04) return shift ? (uint)'3' : '"';
            else if (scanCode == 0x05) return shift ? (uint)'4' : '\'';
            else if (scanCode == 0x06) return shift ? (uint)'5' : '(';
            else if (scanCode == 0x07) return shift ? (uint)'6' : DeadCircumflex;
            else if (scanCode == 0x08) return shift ? (uint)'7' : 0x00E8; // e grave
            else if (scanCode == 0x09) return shift ? (uint)'8' : '_';
            else if (scanCode == 0x0A) return shift ? (uint)'9' : 0x00E7; // c cedilla
            else if (scanCode == 0x0B) return shift ? (uint)'0' : 0x00E0; // a grave
            else if (scanCode == 0x27) normal = 'm';
            else if (scanCode == 0x1A) return DeadCircumflex;
            else if (scanCode == 0x28) return DeadDiaeresis;
        }
        else if (layout == DefenderKeyboardLayout.German)
        {
            if (normal == 'y') normal = 'z'; else if (normal == 'z') normal = 'y';
            if (scanCode == 0x0C) return shift ? (uint)'?' : 0x00DF; // sharp s
            if (scanCode == 0x1A) return shift ? 0x00DCU : 0x00FCU;
            if (scanCode == 0x27) return shift ? 0x00D6U : 0x00F6U;
            if (scanCode == 0x28) return shift ? 0x00C4U : 0x00E4U;
            if (scanCode == 0x29) return shift ? 0x00B0U : DeadCircumflex;
            if (altGraph && scanCode == 0x10) return '@';
            if (altGraph && scanCode == 0x12) return 0x20AC; // euro
        }
        else if (layout == DefenderKeyboardLayout.Spanish)
        {
            if (scanCode == 0x27) return shift ? 0x00D1U : 0x00F1U;
            if (scanCode == 0x1A) return shift ? DeadDiaeresis : DeadCircumflex;
            if (scanCode == 0x28) return DeadAcute;
            if (altGraph && scanCode == 0x12) return 0x20AC;
        }
        else if (layout == DefenderKeyboardLayout.Italian)
        {
            if (scanCode == 0x1A) return shift ? (uint)'^' : 0x00E8;
            if (scanCode == 0x27) return shift ? 0x00E7U : 0x00F2U;
            if (scanCode == 0x28) return shift ? 0x00B0U : 0x00E0U;
            if (scanCode == 0x2B) return shift ? (uint)'|' : 0x00F9U;
            if (altGraph && scanCode == 0x12) return 0x20AC;
        }
        else if (layout == DefenderKeyboardLayout.PortugueseBrazil)
        {
            if (scanCode == 0x27) return shift ? 0x00C7U : 0x00E7U;
            if (scanCode == 0x1A) return shift ? DeadDiaeresis : DeadAcute;
            if (scanCode == 0x28) return shift ? DeadCircumflex : DeadTilde;
            if (altGraph && scanCode == 0x12) return 0x20AC;
        }
        else if (layout == DefenderKeyboardLayout.Japanese)
        {
            if (scanCode == 0x2B) return shift ? (uint)'|' : 0x00A5U; // yen
        }

        if (normal >= 'a' && normal <= 'z')
        {
            if (shift ^ caps) normal -= 32;
            return normal;
        }
        if (!shift) return normal;
        if (layout == DefenderKeyboardLayout.UnitedKingdom && normal == '2') return '"';
        if (layout == DefenderKeyboardLayout.UnitedKingdom && normal == '3') return 0x00A3;
        return Shifted(normal);
    }

    private const uint DeadAcute = 0x0301;
    private const uint DeadGrave = 0x0300;
    private const uint DeadCircumflex = 0x0302;
    private const uint DeadDiaeresis = 0x0308;
    private const uint DeadTilde = 0x0303;

    private static bool IsDead(uint value) => value == DeadAcute || value == DeadGrave ||
        value == DeadCircumflex || value == DeadDiaeresis || value == DeadTilde;

    private static uint SpacingDead(uint dead) => dead switch
    {
        DeadAcute => 0x00B4, DeadGrave => '`', DeadCircumflex => '^',
        DeadDiaeresis => 0x00A8, DeadTilde => '~', _ => dead
    };

    private static uint ApplyDead(uint dead, uint value)
    {
        bool upper = value >= 'A' && value <= 'Z';
        uint lower = upper ? value + 32 : value;
        uint result = 0;
        if (dead == DeadAcute) result = lower switch { 'a'=>0x00E1U,'e'=>0x00E9U,'i'=>0x00EDU,'o'=>0x00F3U,'u'=>0x00FAU,'y'=>0x00FDU,'c'=>0x0107U,'n'=>0x0144U,_=>0 };
        else if (dead == DeadGrave) result = lower switch { 'a'=>0x00E0U,'e'=>0x00E8U,'i'=>0x00ECU,'o'=>0x00F2U,'u'=>0x00F9U,_=>0 };
        else if (dead == DeadCircumflex) result = lower switch { 'a'=>0x00E2U,'e'=>0x00EAU,'i'=>0x00EEU,'o'=>0x00F4U,'u'=>0x00FBU,_=>0 };
        else if (dead == DeadDiaeresis) result = lower switch { 'a'=>0x00E4U,'e'=>0x00EBU,'i'=>0x00EFU,'o'=>0x00F6U,'u'=>0x00FCU,'y'=>0x00FFU,_=>0 };
        else if (dead == DeadTilde) result = lower switch { 'a'=>0x00E3U,'n'=>0x00F1U,'o'=>0x00F5U,_=>0 };
        if (upper && result != 0)
        {
            result = result switch
            {
                0x00E0=>0x00C0U,0x00E1=>0x00C1U,0x00E2=>0x00C2U,0x00E3=>0x00C3U,0x00E4=>0x00C4U,
                0x00E7=>0x00C7U,0x00E8=>0x00C8U,0x00E9=>0x00C9U,0x00EA=>0x00CAU,0x00EB=>0x00CBU,
                0x00EC=>0x00CCU,0x00ED=>0x00CDU,0x00EE=>0x00CEU,0x00EF=>0x00CFU,
                0x00F1=>0x00D1U,0x00F2=>0x00D2U,0x00F3=>0x00D3U,0x00F4=>0x00D4U,0x00F5=>0x00D5U,0x00F6=>0x00D6U,
                0x00F9=>0x00D9U,0x00FA=>0x00DAU,0x00FB=>0x00DBU,0x00FC=>0x00DCU,0x00FD=>0x00DDU,
                _=>result
            };
        }
        return result;
    }

    private static uint Compose(uint first, uint second)
    {
        uint a = first >= 'A' && first <= 'Z' ? first + 32 : first;
        uint b = second >= 'A' && second <= 'Z' ? second + 32 : second;
        if (a == 'a' && b == 'e') return first == 'A' ? 0x00C6U : 0x00E6U;
        if (a == 'o' && b == 'e') return first == 'O' ? 0x0152U : 0x0153U;
        if (a == 's' && b == 's') return 0x00DF;
        if (first == '<' && second == '<') return 0x00AB;
        if (first == '>' && second == '>') return 0x00BB;
        if (first == '-' && second == '>') return 0x2192;
        if (first == '<' && second == '-') return 0x2190;
        if (first == '!' && second == '=') return 0x2260;
        if (first == '<' && second == '=') return 0x2264;
        if (first == '>' && second == '=') return 0x2265;
        if (first == 'c' && second == '/') return 0x00A2;
        if (first == 'e' && second == '=') return 0x20AC;
        return 0;
    }

    private static uint Basic(byte c) => c switch
    {
        0x01=>0x1B,0x02=>'1',0x03=>'2',0x04=>'3',0x05=>'4',0x06=>'5',0x07=>'6',0x08=>'7',0x09=>'8',0x0A=>'9',0x0B=>'0',
        0x0C=>'-',0x0D=>'=',0x0E=>0x08,0x0F=>0x09,0x10=>'q',0x11=>'w',0x12=>'e',0x13=>'r',0x14=>'t',0x15=>'y',0x16=>'u',0x17=>'i',0x18=>'o',0x19=>'p',0x1A=>'[',0x1B=>']',0x1C=>0x0D,
        0x1E=>'a',0x1F=>'s',0x20=>'d',0x21=>'f',0x22=>'g',0x23=>'h',0x24=>'j',0x25=>'k',0x26=>'l',0x27=>';',0x28=>'\'',0x29=>'`',0x2B=>'\\',0x2C=>'z',0x2D=>'x',0x2E=>'c',0x2F=>'v',0x30=>'b',0x31=>'n',0x32=>'m',0x33=>',',0x34=>'.',0x35=>'/',0x39=>' ',_=>0
    };

    private static uint Shifted(uint value) => value switch
    {
        '1'=>'!','2'=>'@','3'=>'#','4'=>'$','5'=>'%','6'=>'^','7'=>'&','8'=>'*','9'=>'(','0'=>')','-'=>'_','='=>'+',
        '['=>'{',']'=>'}',';'=>':','\''=>'"','`'=>'~','\\'=>'|',','=>'<','.'=>'>','/'=>'?',_=>value
    };
}
