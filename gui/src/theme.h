#pragma once

#include <QColor>
#include <QList>
#include <QObject>
#include <QString>

// Application theming (interface polish, tier 2 + tier 4). A theme is a small
// palette of colours; the design-system stylesheet (buildQss) is generated from it,
// so adding a new theme is a single Palette entry in builtinPalettes(). A special
// "system" theme follows the OS light/dark preference and re-applies live when it
// changes.
namespace theme {

// The colour tokens a theme provides. buildQss() turns these into the app QSS.
struct Palette {
    QString id;   // stable key persisted in QSettings
    QString name; // menu label
    bool dark = true;
    QColor window;      // window background
    QColor base;        // inputs / table background
    QColor alt;         // alternating row / pressed
    QColor surface;     // cards / group boxes / tooltips
    QColor border;      // hairlines
    QColor text;        // primary text
    QColor muted;       // secondary text, section headings
    QColor accent;      // focus / selection / interactive highlight
    QColor accentText;  // text on the accent
    QColor selBg;       // selection background
    QColor selText;     // selection text
    QColor headerBg;    // table header background
};

// The built-in themes (Dark, Light). Add your own by appending a Palette here.
QList<Palette> builtinPalettes();

// The full application stylesheet for a palette.
QString buildQss(const Palette& p);

// One selectable theme for the View ▸ Theme menu.
struct ThemeInfo {
    QString id;
    QString name;
};

// Applies themes app-wide and remembers the choice.
class ThemeManager : public QObject {
    Q_OBJECT
public:
    static ThemeManager& instance();

    // Every selectable theme: "system" first, then the built-ins.
    QList<ThemeInfo> themes() const;
    // The persisted choice ("system" by default).
    QString currentId() const;
    // Apply and persist a theme id ("system" resolves to the OS preference).
    void setTheme(const QString& id);
    // Apply the persisted theme (call once at startup).
    void applyInitial();

private:
    ThemeManager();
    void applyResolved(); // resolve "system" → light/dark, then set palette + QSS
    Palette resolve(const QString& id) const;
    bool osPrefersDark() const; // OS light/dark preference (Qt 6.5+ live; else cached)

    QString currentId_;
    bool systemPrefersDark_ = true; // captured from the native palette at startup
};

} // namespace theme
