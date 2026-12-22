#pragma once

#include <QString>

// "Neon grid" theme: dark blue-black panels with hot pink / cyan accents.
// Applied app-wide on top of the Fusion style (see main.cpp).
QString cyberThemeQss();

class QWidget;

// Install before showing the window. An optional action goes next to the controls.
void applyWindowFrame(QWidget *window, QWidget *action = nullptr);