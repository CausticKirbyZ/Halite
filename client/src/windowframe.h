#pragma once

#include <QString>

class QDialog;
class QWidget;

// Install the client's window chrome — frameless base with a title bar
// (icon, title, optional action button, min/max/close controls) plus
// resize grips — on *window*. Install before showing: the title and icon
// are read at construction, so set them first, and the frame then owns
// the window's contents margins (grip + title bar). An optional *action*
// widget rides next to the window controls (e.g. a detached pane's Dock
// button, the screenshot viewer's Save…).
void applyWindowFrame(QWidget *window, QWidget *action = nullptr);

// The dialog form of applyWindowFrame: sets the title (the title bar
// reads it at construction, so it must come first) and installs the
// frame, so every dialog frames the same way. Modality, layout, buttons
// and validation stay with the caller — this only fixes the shared
// setup. An optional *action* (e.g. a dialog's primary button) rides in
// the title bar instead of a bottom button row.
void frameDialog(QDialog *dialog, const QString &title, QWidget *action = nullptr);
