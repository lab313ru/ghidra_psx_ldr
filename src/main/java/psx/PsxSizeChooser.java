package psx;

public class PsxSizeChooser extends PsxComboOption {

	private final static String[] ITEMS = new String[] {
			"0x200000",  // 2 MB - retail console
			"0x400000",  // 4 MB - arcade board
			"0x800000",  // 8 MB - development kit
			"0x1000000", // 16 MB - arcade board
	};

	public PsxSizeChooser(String name, String value, String arg) {
		super(name, value, arg, ITEMS);
	}

	@Override
	public PsxSizeChooser copy() {
		return new PsxSizeChooser(getName(), getValue(), getArg());
	}
}
