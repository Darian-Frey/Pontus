#include "tooldialog.h"

#include "uiutil.h"

#include <QDialogButtonBox>
#include <QFontDatabase>
#include <QFormLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QVBoxLayout>

ToolDialog::ToolDialog(const QString& title, QString cliPath, const QString& note,
                       QList<Field> fields, ArgsBuilder buildArgs, const QString& runLabel,
                       bool mutatesStore, QWidget* parent)
    : QDialog(parent),
      cliPath_(std::move(cliPath)),
      fields_(std::move(fields)),
      buildArgs_(std::move(buildArgs)),
      runLabel_(runLabel),
      mutatesStore_(mutatesStore) {
    setWindowTitle(title);
    resize(680, 480);

    proc_ = new QProcess(this);
    proc_->setProcessChannelMode(QProcess::MergedChannels);
    connect(proc_, &QProcess::readyRead, this, &ToolDialog::onOutput);
    connect(proc_, &QProcess::finished, this, &ToolDialog::onFinished);

    auto* form = new QFormLayout;
    for (const Field& f : fields_) {
        auto* edit = new QLineEdit(f.defaultText);
        edit->setPlaceholderText(f.placeholder);
        edits_.insert(f.key, edit);
        form->addRow(f.label, edit);
    }

    auto* noteLabel = new QLabel(note);
    noteLabel->setWordWrap(true);
    applyMutedText(noteLabel);

    output_ = new QPlainTextEdit;
    output_->setReadOnly(true);
    output_->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    output_->setPlaceholderText(QStringLiteral("Output appears here…"));

    runBtn_ = new QPushButton(runLabel_);
    runBtn_->setDefault(true);
    connect(runBtn_, &QPushButton::clicked, this, &ToolDialog::onRun);
    auto* closeBtn = new QPushButton(QStringLiteral("Close"));
    connect(closeBtn, &QPushButton::clicked, this, &QDialog::accept);
    auto* buttons = new QDialogButtonBox;
    buttons->addButton(runBtn_, QDialogButtonBox::ActionRole);
    buttons->addButton(closeBtn, QDialogButtonBox::RejectRole);

    auto* layout = new QVBoxLayout(this);
    layout->addLayout(form);
    layout->addWidget(noteLabel);
    layout->addWidget(output_, 1);
    layout->addWidget(buttons);

    if (cliPath_.isEmpty()) {
        output_->appendPlainText(QStringLiteral(
            "pontus-cli not found. Put it on PATH, set PONTUS_CLI, or build the workspace, "
            "then reopen this dialog."));
        runBtn_->setEnabled(false);
    }
}

void ToolDialog::onRun() {
    QMap<QString, QString> values;
    for (const Field& f : fields_) {
        const QString v = edits_.value(f.key)->text().trimmed();
        if (f.required && v.isEmpty()) {
            output_->appendPlainText(QStringLiteral("%1 is required.").arg(f.label));
            return;
        }
        values.insert(f.key, v);
    }

    const QStringList args = buildArgs_(values);
    mutatedDb_.clear();
    output_->clear();
    output_->appendPlainText(QStringLiteral("$ %1 %2\n").arg(cliPath_, args.join(QLatin1Char(' '))));
    setRunning(true);
    proc_->start(cliPath_, args);
}

void ToolDialog::onOutput() {
    output_->appendPlainText(QString::fromUtf8(proc_->readAll()).trimmed());
}

void ToolDialog::onFinished(int exitCode, QProcess::ExitStatus status) {
    setRunning(false);
    if (status == QProcess::CrashExit) {
        output_->appendPlainText(QStringLiteral("\n[process crashed]"));
        return;
    }
    if (exitCode == 0) {
        output_->appendPlainText(QStringLiteral("\n[done]"));
        // A mutating tool seeded the store named in its "db" field; flag it so the
        // main window can refresh the inventory on close.
        if (mutatesStore_ && edits_.contains(QStringLiteral("db"))) {
            mutatedDb_ = edits_.value(QStringLiteral("db"))->text().trimmed();
        }
    } else {
        output_->appendPlainText(QStringLiteral("\n[failed — exit code %1]").arg(exitCode));
    }
}

void ToolDialog::setRunning(bool running) {
    runBtn_->setEnabled(!running);
    runBtn_->setText(running ? QStringLiteral("Running…") : runLabel_);
    for (QLineEdit* edit : edits_) {
        edit->setEnabled(!running);
    }
}
