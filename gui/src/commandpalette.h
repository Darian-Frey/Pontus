#pragma once

#include <QDialog>
#include <QList>
#include <QString>

#include <functional>

class QLineEdit;
class QListWidget;

// One palette entry: a display title, an optional right-aligned hint (shortcut or
// category), and the action to run when chosen.
struct PaletteCommand {
    QString title;
    QString hint;
    std::function<void()> run;
};

// Command palette (F-035): a keyboard-driven launcher (Ctrl+Shift+P). Type to
// filter the command list (case-insensitive substring over title + hint), Up/Down
// to move, Enter to run, Esc to cancel — so every common action, view, saved
// filter and "go to asset" is reachable without the mouse. The palette only picks a
// command; the caller runs it after the dialog closes (so an action that opens its
// own dialog doesn't stack on top of the palette). chosenIndex() is -1 if cancelled.
class CommandPalette : public QDialog {
    Q_OBJECT
public:
    CommandPalette(QList<PaletteCommand> commands, QWidget* parent = nullptr);

    int chosenIndex() const { return chosen_; }

protected:
    bool eventFilter(QObject* obj, QEvent* event) override;

private:
    void refilter(const QString& text);
    void choose();

    QList<PaletteCommand> commands_;
    QLineEdit* filter_ = nullptr;
    QListWidget* list_ = nullptr;
    int chosen_ = -1;
};
