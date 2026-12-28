"""Scrolling over a selected box moves the page; the value changes only with the arrows, keys or the list."""

from __future__ import annotations

import pytest
from PySide6.QtCore import QPoint, QPointF, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QComboBox, QDoubleSpinBox, QScrollArea, QSlider, QSpinBox, QVBoxLayout, QWidget

from contitool.gui.app import create_window
from contitool.gui.widgets.fields import WrappingComboBox


def _combo(cls):
    box = cls()
    box.addItems([str(i) for i in range(60)])
    box.setCurrentIndex(5)
    return box


def _slider():
    box = QSlider(Qt.Orientation.Horizontal)
    box.setValue(5)
    return box


def _spin(cls):
    box = cls()
    box.setValue(5)
    return box


def _value(box) -> float:
    return box.currentIndex() if isinstance(box, QComboBox) else box.value()


@pytest.mark.parametrize("make", [
    lambda: _spin(QSpinBox), lambda: _spin(QDoubleSpinBox), lambda: _combo(QComboBox), lambda: _combo(WrappingComboBox), _slider,
], ids=["spin", "double", "combo", "wrapping", "slider"])  # fmt: skip
def test_scrolling_moves_the_page_not_the_value(make) -> None:
    app, win = create_window()
    area, page, box = QScrollArea(), QWidget(), make()
    lay = QVBoxLayout(page)
    lay.addWidget(box)
    lay.addSpacing(3000)
    area.setWidget(page)
    area.setWidgetResizable(True)
    area.resize(300, 300)
    area.show()
    QApplication.processEvents()
    box.setFocus()
    QTest.wheelEvent(area.windowHandle(), QPointF(box.mapTo(area, box.rect().center())), QPoint(0, -120))
    app.processEvents()
    assert _value(box) == 5 and area.verticalScrollBar().value() > 0
    QTest.keyClick(box, Qt.Key.Key_Down if isinstance(box, QComboBox) else Qt.Key.Key_Up)
    assert _value(box) == 6
    area.close()
    win.close()


def test_an_open_list_still_scrolls() -> None:
    app, win = create_window()
    box = _combo(QComboBox)
    box.setMaxVisibleItems(5)
    box.setStyleSheet("QComboBox { combobox-popup: 0; }")
    box.show()
    box.showPopup()
    app.processEvents()
    view = box.view()
    start = view.verticalScrollBar().value()
    top = view.window()
    QTest.wheelEvent(top.windowHandle(), QPointF(view.viewport().mapTo(top, view.viewport().rect().center())), QPoint(0, -120))
    app.processEvents()
    assert view.verticalScrollBar().value() > start and box.currentIndex() == 5
    box.hidePopup()
    box.close()
    win.close()
