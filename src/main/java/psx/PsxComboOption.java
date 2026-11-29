package psx;

import java.awt.Component;
import java.awt.event.ItemEvent;

import javax.swing.JComboBox;

import ghidra.app.util.AddressFactoryService;
import ghidra.app.util.Option;
import ghidra.program.model.address.AddressFactory;

@SuppressWarnings("removal")
public abstract class PsxComboOption extends Option {

	private final String[] items;
	private final JComboBox<String> editor;

	protected PsxComboOption(String name, String value, String arg, String[] items) {
		super(name, String.class, value, arg, null);

		this.items = items;
		this.editor = new JComboBox<>(items);

		int sel = 0;
		for (int i = 0; i < items.length; ++i) {
			if (items[i].equals(value)) {
				sel = i;
				break;
			}
		}

		editor.setSelectedIndex(sel);
		setValue(items[sel]);

		editor.addItemListener(e -> {
			if (e.getStateChange() == ItemEvent.SELECTED) {
				setValue((String) e.getItem());
			}
		});

		editor.setEditable(false);
	}

	// Ghidra < 12.2
	public Component getCustomEditorComponent() {
		return editor;
	}

	// Ghidra >= 12.2
	public Component getCustomEditorComponent(AddressFactoryService addressFactoryService) {
		return editor;
	}

	@Override
	public boolean parseAndSetValueByType(String str, AddressFactory addressFactory) {
		for (String item : items) {
			if (item.equalsIgnoreCase(str)) {
				setValue(item);
				editor.setSelectedItem(item);
				return true;
			}
		}

		try {
			Long.decode(str);
		} catch (NumberFormatException e) {
			return false;
		}

		setValue(str);
		return true;
	}

	@Override
	public String getValue() {
		return (String) super.getValue();
	}

	@Override
	public abstract PsxComboOption copy();
}
