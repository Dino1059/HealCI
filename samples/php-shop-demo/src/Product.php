<?php
declare(strict_types=1);

namespace Shop;

/**
 * A catalogue product. In the live app index.php loads these and renders the
 * #product-list grid you see in public/index.html.
 */
final class Product
{
    public function __construct(
        public readonly string $name,
        public readonly int $priceVnd,
    ) {
    }

    /** @return Product[] A tiny hard-coded catalogue for the demo. */
    public static function featured(): array
    {
        return [
            new self('Áo thun', 199_000),
            new self('Giày sneaker', 750_000),
            new self('Balo', 420_000),
        ];
    }

    public function priceLabel(): string
    {
        return number_format($this->priceVnd, 0, ',', '.') . '₫';
    }
}
