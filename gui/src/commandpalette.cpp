#include "commandpalette.h"

#include <QKeyEvent>
#include <QLineEdit>
#include <QListWidget>
#include <QVBoxLayout>

namespace {
constexpr int kCommandRole = Qt::UserRole; // stores the index into commands_
} // namespace

CommandPalette::CommandPalette(QList<PaletteCommand> commands, QWidget* parent)
    : QDialog(parent), commands_(std::move(commands)) {
    setWindowTitle(QStringLiteral("Command palette"));
    resize(560, 420);
    setSizeGripEnabled(false);

    filter_ = new QLineEdit;
    filter_->setPlaceholderText(QStringLiteral("Type a command, view, filter or asset…"));
    filter_->setClearButtonEnabled(true);
    filter_->installEventFilter(this); // Up/Down/Enter drive the list below
    connect(filter_, &QLineEdit::textChanged, this, &CommandPalette::refilter);

    list_ = new QListWidget;
    list_->setUniformItemSizes(true);
    // Activating a row (double-click or Enter on the list) chooses it.
    connect(list_, &QListWidget::itemActivated, this, [this](QListWidgetItem*) { choose(); });

    auto* layout = new QVBoxLayout(this);
    layout->addWidget(filter_);
    layout->addWidget(list_, 1);

    refilter(QString());
    filter_->setFocus();
}

void CommandPalette::refilter(const QString& text) {
    list_->clear();
    const QString needle = text.trimmed();
    for (int i = 0; i < commands_.size(); ++i) {
        const PaletteCommand& c = commands_.at(i);
        if (!needle.isEmpty()
            && !c.title.contains(needle, Qt::CaseInsensitive)
            && !c.hint.contains(needle, Qt::CaseInsensitive)) {
            continue;
        }
        auto* item = new QListWidgetItem(c.hint.isEmpty()
                                             ? c.title
                                             : QStringLiteral("%1    —  %2").arg(c.title, c.hint));
        item->setData(kCommandRole, i);
        list_->addItem(item);
    }
    if (list_->count() > 0) {
        list_->setCurrentRow(0);
    }
}

void CommandPalette::choose() {
    QListWidgetItem* item = list_->currentItem();
    if (!item) {
        return;
    }
    chosen_ = item->data(kCommandRole).toInt();
    accept();
}

bool CommandPalette::eventFilter(QObject* obj, QEvent* event) {
    if (obj == filter_ && event->type() == QEvent::KeyPress) {
        auto* key = static_cast<QKeyEvent*>(event);
        switch (key->key()) {
        case Qt::Key_Down:
            if (list_->count() > 0) {
                list_->setCurrentRow(qMin(list_->currentRow() + 1, list_->count() - 1));
            }
            return true;
        case Qt::Key_Up:
            if (list_->count() > 0) {
                list_->setCurrentRow(qMax(list_->currentRow() - 1, 0));
            }
            return true;
        case Qt::Key_Return:
        case Qt::Key_Enter:
            choose();
            return true;
        default:
            break;
        }
    }
    return QDialog::eventFilter(obj, event);
}
