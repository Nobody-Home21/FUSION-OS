#!/usr/bin/env python3
"""Generate Fusion OS's allocation-free 2-bit icon atlas from a pinned Lucide SVG subset."""
from __future__ import annotations
import argparse, hashlib, json
from pathlib import Path
import cairosvg
from PIL import Image
from io import BytesIO

VERSION = "1.25.0"
SVG_HEADER = '<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">'
ICONS = {
"terminal": '<polyline points="4 17 10 11 4 5"/><line x1="12" x2="20" y1="19" y2="19"/>',
"monitor": '<rect width="20" height="14" x="2" y="3" rx="2"/><line x1="8" x2="16" y1="21" y2="21"/><line x1="12" x2="12" y1="17" y2="21"/>',
"info": '<circle cx="12" cy="12" r="10"/><path d="M12 16v-4"/><path d="M12 8h.01"/>',
"settings": '<path d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.38a2 2 0 0 0-.73-2.73l-.15-.09a2 2 0 0 1-1-1.74v-.51a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z"/><circle cx="12" cy="12" r="3"/>',
"folder": '<path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/>',
"user-round": '<circle cx="12" cy="8" r="5"/><path d="M20 21a8 8 0 0 0-16 0"/>',
"hard-drive": '<line x1="22" x2="2" y1="12" y2="12"/><path d="M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"/><line x1="6" x2="6.01" y1="16" y2="16"/><line x1="10" x2="10.01" y1="16" y2="16"/>',
"image": '<rect width="18" height="18" x="3" y="3" rx="2"/><circle cx="9" cy="9" r="2"/><path d="m21 15-3.086-3.086a2 2 0 0 0-2.828 0L6 21"/>',
"music": '<path d="M9 18V5l12-2v13"/><circle cx="6" cy="18" r="3"/><circle cx="18" cy="16" r="3"/>',
"package": '<path d="m7.5 4.27 9 5.15"/><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/><polyline points="3.29 7 12 12 20.71 7"/><line x1="12" x2="12" y1="22" y2="12"/>',
"type": '<polyline points="4 7 4 4 20 4 20 7"/><line x1="9" x2="15" y1="20" y2="20"/><line x1="12" x2="12" y1="4" y2="20"/>',
"file-text": '<path d="M14.5 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7.5L14.5 2z"/><polyline points="14 2 14 8 20 8"/><line x1="16" x2="8" y1="13" y2="13"/><line x1="16" x2="8" y1="17" y2="17"/><line x1="10" x2="8" y1="9" y2="9"/>',
"palette": '<circle cx="13.5" cy="6.5" r=".5"/><circle cx="17.5" cy="10.5" r=".5"/><circle cx="8.5" cy="7.5" r=".5"/><circle cx="6.5" cy="12.5" r=".5"/><path d="M12 2a10 10 0 0 0 0 20c.926 0 1.648-.746 1.648-1.688 0-.437-.18-.835-.437-1.125-.29-.289-.438-.652-.438-1.125a1.64 1.64 0 0 1 1.668-1.668h1.996c3.051 0 5.562-2.498 5.562-5.549C21.965 6.012 17.461 2 12 2z"/>',
"clock-3": '<circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16.5 12"/>',
"mouse-pointer-2": '<path d="m4 4 7.07 17 2.51-7.39L21 11.07z"/>',
"keyboard": '<rect width="20" height="16" x="2" y="4" rx="2"/><path d="M6 8h.001M10 8h.001M14 8h.001M18 8h.001M8 12h.001M12 12h.001M16 12h.001M7 16h10"/>',
"accessibility": '<circle cx="12" cy="4" r="2"/><path d="M5 8h14"/><path d="M12 6v6"/><path d="m8 22 4-10 4 10"/>',
"volume-2": '<polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"/><path d="M15.54 8.46a5 5 0 0 1 0 7.07"/><path d="M19.07 4.93a10 10 0 0 1 0 14.14"/>',
"network": '<rect x="16" y="16" width="6" height="6" rx="1"/><rect x="2" y="16" width="6" height="6" rx="1"/><rect x="9" y="2" width="6" height="6" rx="1"/><path d="M5 16v-3a2 2 0 0 1 2-2h10a2 2 0 0 1 2 2v3M12 8v3"/>',
"shield-check": '<path d="M20 13c0 5-3.5 7.5-8 9-4.5-1.5-8-4-8-9V5l8-3 8 3z"/><path d="m9 12 2 2 4-4"/>',
"app-window": '<rect x="2" y="4" width="20" height="16" rx="2"/><path d="M2 8h20"/><path d="M6 6h.01M10 6h.01"/>',
"globe-2": '<circle cx="12" cy="12" r="10"/><path d="M12 2a15.3 15.3 0 0 1 0 20M2 12h20M12 2a15.3 15.3 0 0 0 0 20"/>',
"search": '<circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/>',
"bell": '<path d="M18 8A6 6 0 0 0 6 8c0 7-3 7-3 9h18c0-2-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/>',
"wifi": '<path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M1.42 9a16 16 0 0 1 21.16 0"/><path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><line x1="12" x2="12.01" y1="20" y2="20"/>',
"lock-keyhole": '<rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/><circle cx="12" cy="16" r="1"/>',
"power": '<path d="M12 2v10"/><path d="M18.4 6.6a9 9 0 1 1-12.77.04"/>',

"house": '<path d="m3 11 9-8 9 8"/><path d="M5 10v10h14V10"/><path d="M9 20v-6h6v6"/>',
"trash-2": '<path d="M3 6h18"/><path d="M8 6V4h8v2"/><path d="M19 6l-1 14H6L5 6"/><path d="M10 11v5M14 11v5"/>',
"file-symlink": '<path d="M14.5 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7.5L14.5 2z"/><polyline points="14 2 14 8 20 8"/><path d="m10 17 4-4-4-4"/><path d="M14 13H7"/>',
"folder-down": '<path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/><path d="M12 10v6"/><path d="m9 13 3 3 3-3"/>',
"folder-image": '<path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/><circle cx="9" cy="12" r="1"/><path d="m7 17 3-3 2 2 2-2 3 3"/>',
"folder-music": '<path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/><path d="M12 17v-6l5-1v5"/><circle cx="10" cy="17" r="2"/><circle cx="15" cy="15" r="2"/>',
"gamepad-2": '<line x1="6" x2="10" y1="11" y2="11"/><line x1="8" x2="8" y1="9" y2="13"/><line x1="15" x2="15.01" y1="12" y2="12"/><line x1="18" x2="18.01" y1="10" y2="10"/><path d="M17.32 5H6.68A4 4 0 0 0 2.7 8.6l-.4 5A4 4 0 0 0 6.28 18c1.1 0 2.15-.46 2.9-1.27L10.76 15h2.48l1.58 1.73A3.94 3.94 0 0 0 17.72 18a4 4 0 0 0 3.98-4.4l-.4-5A4 4 0 0 0 17.32 5Z"/>',
"folder-cog": '<path d="M10.5 20H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h3.9a2 2 0 0 1 1.69.9l.81 1.2A2 2 0 0 0 12.1 6H20a2 2 0 0 1 2 2v3"/><circle cx="17" cy="17" r="3"/><path d="M17 12v2M17 20v2M12 17h2M20 17h2M13.5 13.5l1.4 1.4M19.1 19.1l1.4 1.4M20.5 13.5l-1.4 1.4M14.9 19.1l-1.4 1.4"/>',
"cpu": '<rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><path d="M9 1v3M15 1v3M9 20v3M15 20v3M20 9h3M20 14h3M1 9h3M1 14h3"/>',
"circuit-board": '<rect width="18" height="18" x="3" y="3" rx="2"/><path d="M11 9h4a2 2 0 0 0 2-2V3M11 15h3a2 2 0 0 1 2 2v4M8 12h8M3 9h3M3 15h5"/><circle cx="8" cy="9" r="2"/><circle cx="8" cy="15" r="2"/><circle cx="18" cy="12" r="2"/>',
"calendar-days": '<path d="M8 2v4M16 2v4"/><rect width="18" height="18" x="3" y="4" rx="2"/><path d="M3 10h18M8 14h.01M12 14h.01M16 14h.01M8 18h.01M12 18h.01"/>',
}
ENUM_NAMES = {name: ''.join(part.capitalize() for part in name.split('-')) for name in ICONS}

def svg_text(nodes: str) -> str:
    return SVG_HEADER + nodes + '</svg>\n'

def render_mask(svg: str, size: int) -> list[int]:
    scale = 4
    png = cairosvg.svg2png(bytestring=svg.encode(), output_width=size*scale, output_height=size*scale)
    img = Image.open(BytesIO(png)).convert('RGBA').resize((size,size), Image.Resampling.LANCZOS)
    rows=[]
    for y in range(size):
        packed=0
        for x in range(size):
            a=img.getpixel((x,y))[3]
            q=0 if a < 24 else 1 if a < 104 else 2 if a < 208 else 3
            packed |= q << (x*2)
        rows.append(packed)
    return rows

def emit_row_method(bits: int, masks: dict[str,list[int]]) -> str:
    cstype='uint' if bits==16 else 'ulong'; suffix='U' if bits==16 else 'UL'
    lines=[f'            private static {cstype} IconRow{bits}(DefenderIcon icon, int row)', '            {', '                return icon switch', '                {']
    for icon, rows in masks.items():
        lines += [f'                    DefenderIcon.{ENUM_NAMES[icon]} => row switch', '                    {']
        width=8 if bits==16 else 16
        lines += [f'                        {i} => 0x{v:0{width}X}{suffix},' for i,v in enumerate(rows)]
        lines += [f'                        _ => 0{suffix}', '                    },']
    lines += [f'                    _ => 0{suffix}', '                };', '            }']
    return '\n'.join(lines)

def generate(root: Path) -> None:
    third=root/'third_party'/'lucide-icons'; selected=third/'selected'; selected.mkdir(parents=True,exist_ok=True)
    hashes={}; m16={}; m32={}
    for name,nodes in ICONS.items():
        text=svg_text(nodes); p=selected/f'{name}.svg'; p.write_text(text,encoding='utf-8',newline='\n')
        hashes[name]=hashlib.sha256(text.encode()).hexdigest(); m16[name]=render_mask(text,16); m32[name]=render_mask(text,32)
    manifest={'library':'Lucide','version':VERSION,'source':'https://github.com/lucide-icons/lucide','license':'ISC; selected Feather-derived icons additionally MIT','rendering':'24x24 SVG -> 4x oversampled alpha -> Lanczos -> 2-bit packed masks','icons':[{'name':n,'enum':ENUM_NAMES[n],'sha256':hashes[n]} for n in ICONS]}
    (third/'MANIFEST.json').write_text(json.dumps(manifest,indent=2)+'\n',encoding='utf-8')
    enum='\n'.join(['        private enum DefenderIcon : byte','        {']+[f'            {ENUM_NAMES[n]} = {i},' for i,n in enumerate(ICONS)]+['        }'])
    template='''// <auto-generated> DefenderOS v0.42. Source: Lucide __VERSION__; see third_party/lucide-icons. </auto-generated>
internal static unsafe partial class Kernel
{
__ENUM__

        private static class DefenderIconAtlas
        {
            internal const string SourceName = "Lucide";
            internal const string SourceVersion = "__VERSION__";
            internal const int IconCount = __COUNT__;

            internal static void Draw(int x, int y, DefenderIcon icon, int size, bool selected)
            {
                int actual = size <= 16 ? 16 : 32;
                int radius = actual == 16 ? 4 : 8;
                uint tile = TileColor(icon);
                uint border = selected ? DefenderThemeRuntime.FocusRing : DefenderThemeRuntime.BorderSoft;
                int shadowOffset = actual == 16 ? 1 : 2;
                FramebufferConsole.FillRoundedRectangle(x + shadowOffset, y + shadowOffset, actual, actual, radius, DefenderThemeRuntime.Shadow);
                FramebufferConsole.FillVerticalGradient(x, y, actual, actual, Lighten(tile, 18), tile);
                FramebufferConsole.DrawRoundedRectangle(x, y, actual, actual, radius, border);
                DrawMask(x, y, icon, actual, selected ? 0x00FFFFFFU : 0x00F3F7FCU);
            }

            internal static void DrawBare(int x, int y, DefenderIcon icon, int size, uint color)
            {
                DrawMask(x, y, icon, size <= 16 ? 16 : 32, color);
            }

            private static void DrawMask(int x, int y, DefenderIcon icon, int size, uint color)
            {
                if (size == 16)
                {
                    for (int row = 0; row < 16; row++)
                    {
                        uint packed = IconRow16(icon, row);
                        for (int column = 0; column < 16; column++)
                        {
                            int alpha = (int)((packed >> (column * 2)) & 3U);
                            if (alpha != 0) FramebufferConsole.BlendPixel(x + column, y + row, color, alpha, 3);
                        }
                    }
                    return;
                }
                for (int row = 0; row < 32; row++)
                {
                    ulong packed = IconRow32(icon, row);
                    for (int column = 0; column < 32; column++)
                    {
                        int alpha = (int)((packed >> (column * 2)) & 3UL);
                        if (alpha != 0) FramebufferConsole.BlendPixel(x + column, y + row, color, alpha, 3);
                    }
                }
            }

            private static uint TileColor(DefenderIcon icon)
            {
                return icon switch
                {
                    DefenderIcon.Terminal => 0x00152638U,
                    DefenderIcon.Monitor => 0x001D5F9CU,
                    DefenderIcon.Info => 0x003E4FA8U,
                    DefenderIcon.Settings => 0x00226073U,
                    DefenderIcon.Folder => 0x00B97B17U,
                    DefenderIcon.UserRound => 0x006B45B8U,
                    DefenderIcon.HardDrive => 0x001A7555U,
                    DefenderIcon.Image => 0x001B738CU,
                    DefenderIcon.Music => 0x00A7446AU,
                    DefenderIcon.Package => 0x003B536CU,
                    DefenderIcon.Type => 0x003A5F9EU,
                    DefenderIcon.Palette => 0x00914780U,
                    DefenderIcon.Clock3 => 0x003A5F9EU,
                    DefenderIcon.MousePointer2 => 0x00206578U,
                    DefenderIcon.Keyboard => 0x003B536CU,
                    DefenderIcon.Accessibility => 0x005B4AA4U,
                    DefenderIcon.Volume2 => 0x00914B61U,
                    DefenderIcon.Network => 0x001B738CU,
                    DefenderIcon.ShieldCheck => 0x001A7555U,
                    DefenderIcon.AppWindow => 0x003E4FA8U,
                    DefenderIcon.Globe2 => 0x001D5F9CU,
                    DefenderIcon.Search => 0x003B536CU,
                    DefenderIcon.Bell => 0x00914780U,
                    DefenderIcon.Wifi => 0x001A7555U,
                    DefenderIcon.LockKeyhole => 0x005B4AA4U,
                    DefenderIcon.Power => 0x00A53F4FU,
                    DefenderIcon.CalendarDays => 0x003E4FA8U,
                    DefenderIcon.House => 0x001D5F9CU,
                    DefenderIcon.Trash2 => 0x00636B73U,
                    DefenderIcon.FileSymlink => 0x003E4FA8U,
                    DefenderIcon.FolderDown => 0x00B97B17U,
                    DefenderIcon.FolderImage => 0x001B738CU,
                    DefenderIcon.FolderMusic => 0x00A7446AU,
                    DefenderIcon.Gamepad2 => 0x006B45B8U,
                    DefenderIcon.FolderCog => 0x00226073U,
                    DefenderIcon.Cpu => 0x005B4AA4U,
                    DefenderIcon.CircuitBoard => 0x001A7555U,
                    _ => 0x00494E8EU
                };
            }

            private static uint Lighten(uint color, int amount)
            {
                int r = (int)((color >> 16) & 0xFFU) + amount;
                int g = (int)((color >> 8) & 0xFFU) + amount;
                int b = (int)(color & 0xFFU) + amount;
                if (r > 255) r = 255; if (g > 255) g = 255; if (b > 255) b = 255;
                return (uint)((r << 16) | (g << 8) | b);
            }

__ROWS16__

__ROWS32__
        }
}
'''
    generated=(template.replace('__VERSION__',VERSION).replace('__COUNT__',str(len(ICONS))).replace('__ENUM__',enum).replace('__ROWS16__',emit_row_method(16,m16)).replace('__ROWS32__',emit_row_method(32,m32)))
    dst=root/'src'/'Defender.Kernel'/'DefenderIconAtlas.Generated.cs'; dst.write_text(generated,encoding='utf-8',newline='\n')
    print(f'Generated {len(ICONS)} icons: {dst}')

def main():
    p=argparse.ArgumentParser(); p.add_argument('--root',type=Path,default=Path(__file__).resolve().parents[1]); args=p.parse_args(); generate(args.root)
if __name__=='__main__': main()
