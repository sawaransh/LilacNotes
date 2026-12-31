package com.sawaransh.lilacnotes.presentation.screens.edit.components

import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.Text
import androidx.compose.material3.TextField
import androidx.compose.material3.TextFieldDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.autofill.AutofillNode
import androidx.compose.ui.autofill.AutofillType
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.layout.boundsInWindow
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.platform.LocalAutofill
import androidx.compose.ui.platform.LocalAutofillTree
import com.sawaransh.lilacnotes.presentation.components.AutoFillRequestHandler
import com.sawaransh.lilacnotes.presentation.components.connectNode
import com.sawaransh.lilacnotes.presentation.components.defaultFocusChangeAutoFill

@OptIn(ExperimentalComposeUiApi::class)
@Composable
fun CustomTextField(
    value: TextFieldValue,
    onValueChange: (TextFieldValue) -> Unit,
    placeholder: String,
    shape: RoundedCornerShape = RoundedCornerShape(0.dp),
    interactionSource: MutableInteractionSource = MutableInteractionSource(),
    singleLine: Boolean = false,
    modifier: Modifier = Modifier,
    hideContent: Boolean = false,
    useMonoSpaceFont: Boolean = false,
    autofillTypes: List<AutofillType>? = null
) {
    val autoFillHandler = if (autofillTypes != null) AutoFillRequestHandler(autofillTypes = autofillTypes,
        onFill = {
            onValueChange(TextFieldValue(it))
        }
    ) else null

    val visualTransformation = if (hideContent) {
        PasswordVisualTransformation()
    } else {
        VisualTransformation.None
    }
    
    // Determine if this is a password field based on autofill types or hideContent flag
    val isPasswordField = hideContent || (autofillTypes != null && 
        (autofillTypes.contains(AutofillType.Password) || 
         autofillTypes.contains(AutofillType.NewPassword)))


    
    TextField(
        value = value,
        textStyle = if (useMonoSpaceFont) LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace) else LocalTextStyle.current,
        visualTransformation = visualTransformation,
        onValueChange = {
            onValueChange(it)
            if (it.text.isEmpty()) autoFillHandler?.requestVerifyManual()
        },
        interactionSource = interactionSource,
        keyboardOptions = androidx.compose.foundation.text.KeyboardOptions(
            autoCorrect = !isPasswordField,
            keyboardType = if (isPasswordField) KeyboardType.Password else KeyboardType.Text,
            capitalization = if (isPasswordField) KeyboardCapitalization.None else KeyboardCapitalization.Sentences,
        ),
        modifier = modifier
            .fillMaxWidth()
            .clip(shape)
            .then(
                if (autoFillHandler != null) {
                    Modifier
                        .connectNode(handler = autoFillHandler)
                        .defaultFocusChangeAutoFill(handler = autoFillHandler)
                } else Modifier
            ),

        singleLine = singleLine,
        colors = TextFieldDefaults.colors(
            focusedContainerColor = Color.Transparent,
            unfocusedContainerColor = Color.Transparent,
            unfocusedIndicatorColor = Color.Transparent,
            focusedIndicatorColor = Color.Transparent,
        ),
        placeholder = {
            Text(placeholder)
        }
    )
}

class UndoRedoState(private val maxHistory: Int = 200) {
    var input by mutableStateOf(TextFieldValue(""))
    private val undoHistory = ArrayDeque<TextFieldValue>()
    private val redoHistory = ArrayDeque<TextFieldValue>()

    init {
        undoHistory.add(input)
    }

    val canUndo: Boolean get() = undoHistory.size > 1
    val canRedo: Boolean get() = redoHistory.isNotEmpty()

    fun reset(value: TextFieldValue) {
        undoHistory.clear()
        redoHistory.clear()
        undoHistory.add(value)
        input = value
    }

    fun onInput(value: TextFieldValue) {
        if (value.text == input.text) {
            input = value
            if (undoHistory.isNotEmpty()) {
                undoHistory[undoHistory.lastIndex] = value
            }
            return
        }
        undoHistory.add(value)
        while (undoHistory.size > maxHistory) {
            undoHistory.removeFirst()
        }
        redoHistory.clear()
        input = value
    }

    fun undo() {
        if (undoHistory.size > 1) {
            val lastState = undoHistory.removeLastOrNull()
            lastState?.let { redoHistory.add(it) }
            undoHistory.lastOrNull()?.let { input = it }
        }
    }

    fun redo() {
        val redoState = redoHistory.removeLastOrNull()
        redoState?.let {
            undoHistory.add(it)
            input = it
        }
    }
}
