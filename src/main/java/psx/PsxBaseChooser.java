package psx;

public class PsxBaseChooser extends PsxComboOption {

	private final static String[] ITEMS = new String[] {
			"0x80000000",
			"0x00000000",
			"0xA0000000",
	};

	public PsxBaseChooser(String name, String value, String arg) {
		super(name, value, arg, ITEMS);
	}

	@Override
	public PsxBaseChooser copy() {
		return new PsxBaseChooser(getName(), getValue(), getArg());
	}
}
