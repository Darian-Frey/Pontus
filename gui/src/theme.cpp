#include "theme.h"

#include <QApplication>
#include <QPalette>
#include <QSettings>
#include <QStyleFactory>
#include <QStyleHints>

namespace theme {

QList<Palette> builtinPalettes() {
    Palette dark;
    dark.id = QStringLiteral("dark");
    dark.name = QStringLiteral("Dark");
    dark.dark = true;
    dark.window = QColor(0x1e, 0x21, 0x27);
    dark.base = QColor(0x26, 0x2a, 0x33);
    dark.alt = QColor(0x2b, 0x30, 0x3b);
    dark.surface = QColor(0x23, 0x27, 0x30);
    dark.border = QColor(0x3a, 0x40, 0x4b);
    dark.text = QColor(0xd7, 0xda, 0xe0);
    dark.muted = QColor(0x8b, 0x94, 0xa3);
    dark.accent = QColor(0x4a, 0x9e, 0xf0);
    dark.accentText = QColor(0xff, 0xff, 0xff);
    dark.selBg = QColor(0x2f, 0x45, 0x62);
    dark.selText = QColor(0xea, 0xf2, 0xff);
    dark.headerBg = QColor(0x22, 0x26, 0x2e);

    // A dark, orange, HUD/terminal "cyber" theme: near-black warm background,
    // burnt-orange outlines, a bright-orange accent, orange text, and black-on-
    // orange for filled elements (selection / accented buttons).
    Palette cyber;
    cyber.id = QStringLiteral("cyber");
    cyber.name = QStringLiteral("Cyber Orange");
    cyber.dark = true;
    cyber.window = QColor(0x0c, 0x08, 0x06);
    cyber.base = QColor(0x15, 0x0f, 0x0a);
    cyber.alt = QColor(0x1d, 0x15, 0x0e);
    cyber.surface = QColor(0x19, 0x11, 0x08);
    cyber.border = QColor(0x94, 0x42, 0x1e);
    cyber.text = QColor(0xf3, 0xb7, 0x8c);
    cyber.muted = QColor(0xbf, 0x6a, 0x3c);
    cyber.accent = QColor(0xff, 0x6a, 0x1f);
    cyber.accentText = QColor(0x14, 0x0f, 0x0a);
    cyber.selBg = QColor(0xa8, 0x48, 0x1b);
    cyber.selText = QColor(0x17, 0x11, 0x0b);
    cyber.headerBg = QColor(0x20, 0x13, 0x08);

    Palette light;
    light.id = QStringLiteral("light");
    light.name = QStringLiteral("Light");
    light.dark = false;
    light.window = QColor(0xf4, 0xf5, 0xf7);
    light.base = QColor(0xff, 0xff, 0xff);
    light.alt = QColor(0xef, 0xf1, 0xf5);
    light.surface = QColor(0xff, 0xff, 0xff);
    light.border = QColor(0xd4, 0xd8, 0xe0);
    light.text = QColor(0x1f, 0x24, 0x30);
    light.muted = QColor(0x67, 0x70, 0x80);
    light.accent = QColor(0x2f, 0x6f, 0xd6);
    light.accentText = QColor(0xff, 0xff, 0xff);
    light.selBg = QColor(0xd7, 0xe6, 0xfb);
    light.selText = QColor(0x10, 0x23, 0x3f);
    light.headerBg = QColor(0xec, 0xee, 0xf2);

    return {dark, light, cyber};
}

QString buildQss(const Palette& p) {
    const auto h = [](const QColor& c) { return c.name(QColor::HexRgb); };
    QString qss = QStringLiteral(R"QSS(
QWidget { background: @window@; color: @text@; }
QMainWindow, QDialog { background: @window@; }
/* Labels/checkboxes must be transparent, or the global QWidget background paints an
   opaque rectangle behind their text that mismatches the card/group they sit on. */
QLabel, QCheckBox, QRadioButton { background: transparent; }

QMenuBar { background: @window@; border-bottom: 1px solid @border@; }
QMenuBar::item { padding: 4px 10px; background: transparent; }
QMenuBar::item:selected { background: @selBg@; color: @selText@; border-radius: 4px; }
QMenu { background: @surface@; border: 1px solid @border@; padding: 4px; }
QMenu::item { padding: 5px 22px 5px 12px; border-radius: 4px; }
QMenu::item:selected { background: @selBg@; color: @selText@; }
QMenu::separator { height: 1px; background: @border@; margin: 4px 6px; }

QGroupBox {
    border: 1px solid @border@; border-radius: 8px; margin-top: 12px;
    background: @surface@; padding: 8px;
}
QGroupBox::title {
    subcontrol-origin: margin; subcontrol-position: top left; left: 10px;
    padding: 0 5px; color: @muted@; font-weight: 600;
}

QLineEdit, QComboBox, QAbstractSpinBox, QTextEdit, QPlainTextEdit {
    background: @base@; border: 1px solid @border@; border-radius: 6px; padding: 4px 7px;
    selection-background-color: @selBg@; selection-color: @selText@;
}
/* Text edits are scroll areas too — square corners so their scroll bars sit clean. */
QTextEdit, QPlainTextEdit { border-radius: 0; }
QLineEdit:focus, QComboBox:focus, QAbstractSpinBox:focus, QTextEdit:focus {
    border: 1px solid @accent@;
}
/* Disabled inputs (e.g. the annotation editor before an asset is selected) recede
   into the window colour so they clearly read as inactive. */
QLineEdit:disabled, QComboBox:disabled, QAbstractSpinBox:disabled, QTextEdit:disabled {
    background: @window@; color: @muted@; border-color: @border@;
}
QComboBox::drop-down { border: none; width: 18px; }
QComboBox QAbstractItemView {
    background: @base@; border: 1px solid @border@;
    selection-background-color: @selBg@; selection-color: @selText@; outline: none;
}

QPushButton {
    background: @base@; border: 1px solid @border@; border-radius: 6px; padding: 5px 14px;
}
QPushButton:hover { border-color: @accent@; }
QPushButton:pressed { background: @alt@; }
QPushButton:disabled { color: @muted@; border-color: @border@; }
QPushButton:focus { border-color: @accent@; }

/* No border-radius on scroll-area views: a rounded QAbstractScrollArea doesn't clip
   cleanly and lets the horizontal scroll bar draw over the last row's text. */
QTableView, QTableWidget, QTreeView, QListWidget {
    background: @base@; alternate-background-color: @alt@;
    gridline-color: @border@; border: 1px solid @border@;
    selection-background-color: @selBg@; selection-color: @selText@;
    outline: none;
}
QTableView::item, QTableWidget::item { padding: 3px 4px; }
QTableView::item:selected, QTableWidget::item:selected, QListWidget::item:selected {
    background: @selBg@; color: @selText@;
}
QHeaderView { background: @headerBg@; }
QHeaderView::section {
    background: @headerBg@; color: @muted@; padding: 5px 7px;
    border: none; border-right: 1px solid @border@; border-bottom: 1px solid @border@;
    font-weight: 600;
}
QTableCornerButton::section { background: @headerBg@; border: none; }

/* Scroll bars are only lightly recoloured — NOT resized. Overriding the scroll-bar
   extent (width/height) via QSS makes a QAbstractScrollArea reserve one size but
   render another, so the horizontal bar bleeds over the last row's text. Letting
   Fusion own the geometry keeps the bar in its reserved strip; we just tint the
   track and handle to match the theme. */
QScrollBar { background: @base@; }
QScrollBar::handle { background: @border@; border-radius: 3px; }
QScrollBar::handle:hover { background: @muted@; }
QScrollBar::add-page, QScrollBar::sub-page { background: @base@; }

QSplitter::handle { background: @border@; }
QSplitter::handle:hover { background: @accent@; }

QToolTip {
    background: @surface@; color: @text@; border: 1px solid @border@;
    padding: 4px 7px; border-radius: 4px;
}

QStatusBar { color: @muted@; border-top: 1px solid @border@; }
QStatusBar::item { border: none; }

QLabel#assetTitle { font-size: 14px; font-weight: 600; color: @text@; }
QLabel#sectionHeading { color: @muted@; font-weight: 600; }
)QSS");

    struct Tok {
        const char* k;
        QColor v;
    };
    const Tok tokens[] = {
        {"@window@", p.window},   {"@base@", p.base},       {"@alt@", p.alt},
        {"@surface@", p.surface}, {"@border@", p.border},   {"@text@", p.text},
        {"@muted@", p.muted},     {"@accent@", p.accent},   {"@accentText@", p.accentText},
        {"@selBg@", p.selBg},     {"@selText@", p.selText}, {"@headerBg@", p.headerBg},
    };
    for (const Tok& t : tokens) {
        qss.replace(QLatin1String(t.k), h(t.v));
    }
    return qss;
}

// ---- ThemeManager ---------------------------------------------------------

ThemeManager& ThemeManager::instance() {
    static ThemeManager mgr;
    return mgr;
}

ThemeManager::ThemeManager() {
    QSettings settings;
    settings.beginGroup(QStringLiteral("appearance"));
    currentId_ = settings.value(QStringLiteral("theme"), QStringLiteral("system")).toString();
    settings.endGroup();

    // Capture the OS light/dark preference now, from the native palette — before we
    // force Fusion / override the palette (the fallback used on Qt < 6.5).
    systemPrefersDark_ = qApp->palette().color(QPalette::Window).lightness() < 128;

#if QT_VERSION >= QT_VERSION_CHECK(6, 5, 0)
    // Re-apply live when the OS preference flips (only matters in "system").
    connect(qApp->styleHints(), &QStyleHints::colorSchemeChanged, this, [this](Qt::ColorScheme) {
        if (currentId_ == QStringLiteral("system")) {
            applyResolved();
        }
    });
#endif
}

bool ThemeManager::osPrefersDark() const {
#if QT_VERSION >= QT_VERSION_CHECK(6, 5, 0)
    switch (qApp->styleHints()->colorScheme()) {
    case Qt::ColorScheme::Dark:
        return true;
    case Qt::ColorScheme::Light:
        return false;
    default:
        break; // Unknown → fall back
    }
#endif
    return systemPrefersDark_;
}

QList<ThemeInfo> ThemeManager::themes() const {
    QList<ThemeInfo> out{{QStringLiteral("system"), QStringLiteral("System")}};
    for (const Palette& p : builtinPalettes()) {
        out.append({p.id, p.name});
    }
    return out;
}

QString ThemeManager::currentId() const {
    return currentId_;
}

void ThemeManager::setTheme(const QString& id) {
    currentId_ = id;
    QSettings settings;
    settings.beginGroup(QStringLiteral("appearance"));
    settings.setValue(QStringLiteral("theme"), id);
    settings.endGroup();
    applyResolved();
}

void ThemeManager::applyInitial() {
    // Fusion gives a consistent base for our QSS across desktops.
    qApp->setStyle(QStyleFactory::create(QStringLiteral("Fusion")));
    applyResolved();
}

Palette ThemeManager::resolve(const QString& id) const {
    const QList<Palette> palettes = builtinPalettes();
    if (id == QStringLiteral("system")) {
        const bool preferDark = osPrefersDark();
        for (const Palette& p : palettes) {
            if (p.dark == preferDark) {
                return p;
            }
        }
    }
    for (const Palette& p : palettes) {
        if (p.id == id) {
            return p;
        }
    }
    return palettes.first(); // default: dark
}

void ThemeManager::applyResolved() {
    const Palette p = resolve(currentId_);

    QPalette pal;
    pal.setColor(QPalette::Window, p.window);
    pal.setColor(QPalette::Base, p.base);
    pal.setColor(QPalette::AlternateBase, p.alt);
    pal.setColor(QPalette::Text, p.text);
    pal.setColor(QPalette::WindowText, p.text);
    pal.setColor(QPalette::ButtonText, p.text);
    pal.setColor(QPalette::Button, p.base);
    pal.setColor(QPalette::ToolTipBase, p.surface);
    pal.setColor(QPalette::ToolTipText, p.text);
    pal.setColor(QPalette::Highlight, p.selBg);
    pal.setColor(QPalette::HighlightedText, p.selText);
    pal.setColor(QPalette::Mid, p.border);
    pal.setColor(QPalette::PlaceholderText, p.muted);
    pal.setColor(QPalette::Link, p.accent);
    qApp->setPalette(pal);
    qApp->setStyleSheet(buildQss(p));
}

} // namespace theme
