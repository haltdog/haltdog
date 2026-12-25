"""The folders a desktop makes in a home folder, by the names it gives them in each language.

Linux desktops name ~/Documents, ~/Desktop, ~/Pictures, ~/Music and ~/Videos in the language the person chose
(xdg-user-dirs: ~/文档, ~/Dokumente, ~/Рабочий стол), so a guard that knows only the English names misses
`rm -rf ~/文档`. macOS and Windows keep the English names on disk and only show them translated. These are the
names xdg-user-dirs 0.18 gives in its 74 languages; the English ones are listed where they are used.
"""

from __future__ import annotations

import re
import unicodedata

DOCUMENTS: tuple[str, ...] = (
    "Asiakirjat", "Belge", "Belgeler", "Cáipéisí", "Dakumenty", "Documente", "Documenten", "Documenti",
    "Documentos", "Dokumen", "Dokumendid", "Dokument", "Dokumenta", "Dokumentai", "Dokumente", "Dokumenter",
    "Dokumenti", "Dokumentoj", "Dokumentuak", "Dokumentumok", "Dokumenty", "Sgrìobhainnean", "Skjöl", "Teulioù",
    "Tài liệu", "Vesiqalar", "Έγγραφα", "Дакументы", "Документа", "Документи", "Документы", "Иш кагаздар",
    "Құжаттар", "מסמכים", "المستندات", "سند\u200cها", "لاسوندونه", "दस्तऐवज", "दस्तावेज़", "ডকুমেন্টবোৰ", "ਦਸਤਾਵੇਜ਼",
    "દસ્તાવેજો", "ଦଲିଲ", "ஆவணங்கள்", "పత్రములు", "ದಸ್ತಾವೇಜುಗಳು", "രേഖകള്\u200d", "เอกสาร", "ドキュメント", "文件", "文档", "문서",
)

DESKTOP: tuple[str, ...] = (
    "An deasg", "Asztal", "Bureau", "Bureaublad", "Burev", "Darbastalis", "Darbvirsma", "Deasc", "Destop",
    "Escriptori", "Escritorio", "Escritoriu", "Hapësira e punës", "Labortablo", "Mahaigaina", "Masaüstü",
    "Màn hình nền", "Namizje", "Plocha", "Pulpit", "Radna površ", "Radna površina", "Schreibtisch", "Schrievdisk",
    "Scriptorio", "Scritori", "Scrivania", "Sermase", "Skjáborð", "Skrivbord", "Skrivebord", "Stoł", "Työpöytä",
    "Töölaud", "Werkskerm", "Área de Trabalho", "Área de trabalho", "Επιφάνεια εργασίας", "Жұмыс үстелі",
    "Иш столу", "Плот", "Површина", "Рабочий стол", "Радна површ", "Стол", "Стільниця", "שולחן עבודה", "سرپاڼه",
    "سطح المكتب", "میز\u200cکار", "डेस्कटॉप", "ডেস্কট'প", "ਡੈਸਕਟਾਪ", "ડેસ્કટોપ", "ଡେସ୍କଟପ", "பணிமேடை", "డెస్కుటాప్",
    "ಗಣಕತೆರೆ", "പണിയിടം", "พื้นโต๊ะ", "デスクトップ", "桌面", "바탕화면",
)

PICTURES: tuple[str, ...] = (
    "Afbeeldingen", "Attēli", "Bilder", "Bildoj", "Bilete", "Billeder", "Billers", "Dealbhan", "Figura", "Gambar",
    "Imachens", "Imagens", "Images", "Imagines", "Imagjins", "Imatges", "Imaxes", "Immagini", "Imágenes",
    "Imáxenes", "Irudiak", "Kuvat", "Képek", "Malunki", "Myndir", "Obrazy", "Obrázky", "Paveikslėliai", "Pictiúir",
    "Pildid", "Poze", "Prente", "Resimler", "Skeudennoù", "Slike", "Wêne", "Εικόνες", "Изображения", "Картинки",
    "Малюнкі", "Слике", "Слики", "Суреттер", "Сүрөттөр", "תמונות", "الصور", "انځورونه", "عکس\u200cها", "छायाचित्र",
    "तस्वीर", "ছবিবোৰ", "ਤਸਵੀਰਾਂ", "ચિત્રો", "ଚିତ୍ରଗୁଡିକ", "படங்கள்", "చిత్రములు", "ಚಿತ್ರಗಳು", "ചിത്രങ്ങള്\u200d",
    "รูปภาพ", "Ảnh", "图片", "圖片", "画像", "사진",
)

MUSIC: tuple[str, ...] = (
    "Ceol", "Ceòl", "Glasba", "Glazba", "Hudba", "Mosica", "Musica", "Musiche", "Musiek", "Musiikki", "Musik",
    "Musika", "Musikk", "Musique", "Musıqi", "Muusika", "Muzică", "Muziek", "Muzika", "Muziko", "Muzikë", "Muzyka",
    "Muzîk", "Música", "Músicas", "Müzik", "Mūzika", "Nhạc", "Sonerezh", "Tónlist", "Zenék", "Μουσική", "Музика",
    "Музыка", "מוסיקה", "الموسيقى", "موسیقی", "ټنګټکور", "संगीत", "সংগীত", "ਸੰਗੀਤ", "સંગીત", "ସଙ୍ଗୀତ", "இசை",
    "సంగీతం", "ಸಂಗೀತ", "സംഗീതം", "ดนตรี", "音乐", "音楽", "音樂", "음악",
)

VIDEOS: tuple[str, ...] = (
    "Bideoak", "Filme", "Físeáin", "Snimke", "Videa", "Video", "Video's", "Videod", "Videoioù", "Videoj",
    "Videoklip", "Videoklipp", "Videolar", "Videot", "Videothan", "Videók", "Vidios", "Vidéos", "Vídeos", "Vídeó",
    "Vîdeo", "Wideo", "Βίντεο", "Видеа", "Видео", "Видеолар", "Видеолор", "Відео", "Відэа", "וידאו", "الفيديو",
    "ليديزې", "ویدیوها", "वीडियो", "व्हिडिओज्", "ভিডিঅ'বোৰ", "ਵੀਡਿਓ", "વિડિયો", "ଭିଡିଓ", "வீடியோக்கள்", "వీడియోలు",
    "ವಿಡಿಯೊಗಳು", "വീഡിയോകള്\u200d", "วีดิทัศน์", "Ảnh động", "ビデオ", "影片", "视频", "비디오",
)


def pattern(*groups: tuple[str, ...]) -> str:
    """A regex alternation of these names, longest first, each also as macOS writes it (decomposed accents), with a
    space in a name also matched escaped (`Рабочий\\ стол`)."""
    names: set[str] = set()
    for group in groups:
        for name in group:
            names.add(name)
            names.add(unicodedata.normalize("NFD", name))
    parts = []
    for name in sorted(names, key=lambda s: (-len(s), s)):
        parts.append(r"(?:\\?\s|%20)".join(re.escape(word) for word in name.split(" ")))
    return "|".join(parts)
