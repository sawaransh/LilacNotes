package com.sawaransh.lilacnotes.presentation.screens.edit

import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.input.TextFieldValue
import com.sawaransh.lilacnotes.presentation.screens.edit.components.UndoRedoState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class UndoRedoStateTest {

    @Test
    fun resetSetsBaselineSoUndoDoesNotWipeExistingNote() {
        val state = UndoRedoState()
        val loaded = TextFieldValue("Existing note body", TextRange(18))
        state.reset(loaded)

        assertFalse(state.canUndo)
        state.undo()
        assertEquals("Existing note body", state.input.text)

        state.onInput(TextFieldValue("Existing note body!", TextRange(19)))
        assertTrue(state.canUndo)
        state.undo()
        assertEquals("Existing note body", state.input.text)
        assertEquals(TextRange(18), state.input.selection)
    }

    @Test
    fun cursorOnlyMovesDoNotCreateDuplicateUndoSteps() {
        val state = UndoRedoState()
        state.reset(TextFieldValue("Hello world", TextRange(11)))
        state.onInput(TextFieldValue("Hello world", TextRange(5)))
        state.onInput(TextFieldValue("Hello world", TextRange(0)))
        assertFalse(state.canUndo)

        state.onInput(TextFieldValue("Hello Lilac", TextRange(11)))
        assertTrue(state.canUndo)
        state.undo()
        assertEquals("Hello world", state.input.text)

        assertTrue(state.canRedo)
        state.redo()
        assertEquals("Hello Lilac", state.input.text)
    }

    @Test
    fun enforcesMaxHistoryBound() {
        val state = UndoRedoState(maxHistory = 5)
        state.reset(TextFieldValue("v0", TextRange(2)))
        for (i in 1..10) {
            state.onInput(TextFieldValue("v$i", TextRange(2)))
        }
        var steps = 0
        while (state.canUndo) {
            state.undo()
            steps++
        }
        assertEquals(4, steps)
        assertEquals("v6", state.input.text)
    }
}
